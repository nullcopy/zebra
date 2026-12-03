//! NU8 acceptance against real zebrad processes and local P2P peers.

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use color_eyre::eyre::{eyre, Context, Result};
use tempfile::TempDir;
use zebra_chain::{
    block::{self, Block, Height},
    parameters::{
        testnet::{ConfiguredActivationHeights, ConfiguredCheckpoints, RegtestParameters},
        Network, NetworkUpgrade,
    },
    serialization::{ZcashDeserializeInto, ZcashSerialize},
};
use zebra_node_services::rpc_client::RpcRequestClient;
use zebra_rpc::{
    client::{BlockProposalResponse, PeerInfo},
    server::OPENED_RPC_ENDPOINT_MSG,
};
use zebra_test::{args, command::TestChild};
use zebrad::config::ZebradConfig;

use crate::common::{
    config::{os_assigned_rpc_port_config, read_listen_addr_from_logs, testdir},
    launch::{kill_and_assert_stopped, wait_for_mempool_activation, ZebradTestDirExt},
    regtest::MiningRpcMethods,
};

const ACTIVATION: u32 = 10;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(60);
const SYNC_TIMEOUT: Duration = Duration::from_secs(120);
const TEST_TIMEOUT: Duration = Duration::from_secs(480);

mod transparent;

struct Node {
    child: TestChild<TempDir>,
    p2p: SocketAddr,
    rpc: RpcRequestClient,
}

impl Node {
    async fn start(
        config: &ZebradConfig,
        state_dir: &Path,
        peer: Option<SocketAddr>,
    ) -> Result<Self> {
        let mut config = config.clone();
        config.network.initial_testnet_peers = peer.into_iter().map(|a| a.to_string()).collect();
        config.state.cache_dir = state_dir.to_owned();
        // Keep endpoint discovery without filling child pipes during RPC-driven mining.
        config.tracing.filter =
            Some("warn,zebra_network::peer_set::initialize=info,zebra_rpc::server=info".to_owned());

        // The log reader blocks; don't use a Tokio worker while waiting for a child.
        tokio::task::spawn_blocking(move || {
            let mut child = testdir()?
                .with_exact_config(&config)?
                .spawn_child(args!["start"])?
                .with_timeout(STARTUP_TIMEOUT)?;
            let p2p = read_listen_addr_from_logs(&mut child, "Opened Zcash protocol endpoint at ")?;
            let rpc_addr = read_listen_addr_from_logs(&mut child, OPENED_RPC_ENDPOINT_MSG)?;
            Ok(Self {
                child,
                p2p,
                rpc: RpcRequestClient::new_with_timeout(rpc_addr, Duration::from_secs(15)),
            })
        })
        .await?
    }

    fn stop(self) -> Result<()> {
        // The fixture writes the non-finalized backup synchronously before exposing each tip.
        kill_and_assert_stopped(self.child)
    }

    async fn wait_for_tip(&self, height: u32, hash: block::Hash) -> Result<()> {
        let mut last_tip = None;
        tokio::time::timeout(SYNC_TIMEOUT, async {
            loop {
                let info = self.rpc.blockchain_info().await?;
                last_tip = Some((info.blocks(), info.best_block_hash()));
                // An empty state's RPC summary can report the network genesis as
                // its default tip. Require the block to be readable from state too.
                if last_tip == Some((Height(height), hash))
                    && self
                        .rpc
                        .get_block(i32::try_from(height)?)
                        .await
                        .is_ok_and(|block| block.is_some_and(|block| block.hash() == hash))
                {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .wrap_err_with(|| {
            format!(
                "node {} did not reach {height}/{hash}; last tip: {last_tip:?}",
                self.p2p
            )
        })?
    }

    async fn wait_for_peer(&self) -> Result<()> {
        tokio::time::timeout(SYNC_TIMEOUT, async {
            loop {
                let peers: Vec<PeerInfo> = self
                    .rpc
                    .json_result_from_call("getpeerinfo", "[]")
                    .await
                    .map_err(|err| eyre!(err))?;
                if !peers.is_empty() {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .wrap_err_with(|| format!("node {} did not connect to its loopback seed", self.p2p))?
    }

    async fn block_at(&self, height: u32) -> Result<Arc<Block>> {
        self.rpc
            .get_block(i32::try_from(height)?)
            .await
            .map_err(|err| eyre!(err))?
            .ok_or_else(|| eyre!("missing block at height {height}"))
    }

    async fn assert_block(&self, height: u32, hash: block::Hash) -> Result<()> {
        assert_eq!(
            self.block_at(height).await?.hash(),
            hash,
            "best chain at height {height}"
        );
        Ok(())
    }

    async fn rewind_and_restore(
        &self,
        network: &Network,
        invalidated: block::Hash,
        restored_height: u32,
        restored_tip: block::Hash,
    ) -> Result<()> {
        let previous = self.block_at(ACTIVATION - 2).await?.hash();
        let params = serde_json::to_string(&[invalidated.to_string()])?;
        self.rpc
            .json_result_from_call::<()>("invalidateblock", &params)
            .await
            .map_err(|err| eyre!(err))?;
        self.wait_for_tip(ACTIVATION - 2, previous).await?;

        // The next-block epoch must also return to NU7, not just the best tip.
        // A tip immediately before activation would still verify NU8 mempool transactions.
        let (candidate, height) = self.rpc.block_from_template(network).await?;
        assert_eq!(height, Height(ACTIVATION - 1));
        assert!(candidate.transactions[0].version() < 7);

        let reconsidered: Vec<block::Hash> = self
            .rpc
            .json_result_from_call("reconsiderblock", &params)
            .await
            .map_err(|err| eyre!(err))?;
        assert!(reconsidered.contains(&invalidated));
        self.wait_for_tip(restored_height, restored_tip).await?;
        let (candidate, height) = self.rpc.block_from_template(network).await?;
        assert_eq!(height, Height(restored_height + 1));
        assert_eq!(candidate.transactions[0].version(), 7);
        Ok(())
    }

    async fn propose_and_submit(
        &self,
        network: &Network,
        expected_height: u32,
    ) -> Result<block::Hash> {
        let (block, height) = self.rpc.block_from_template(network).await?;
        assert_eq!(height, Height(expected_height));
        self.submit_proposal(block, expected_height).await
    }

    async fn submit_proposal(&self, mut block: Block, expected_height: u32) -> Result<block::Hash> {
        assert_eq!(block.coinbase_height(), Some(Height(expected_height)));
        if expected_height >= ACTIVATION {
            assert_eq!(block.transactions[0].version(), 7);
        } else {
            assert!(block.transactions[0].version() < 7);
        }
        // `generate` uses the template's zero nonce. Force a different block hash
        // even if both branches build identical coinbases and timestamps.
        Arc::make_mut(&mut block.header).nonce = [1; 32].into();

        let data = hex::encode(block.zcash_serialize_to_vec()?);
        let response: BlockProposalResponse = self
            .rpc
            .json_result_from_call(
                "getblocktemplate",
                format!(r#"[{{"mode":"proposal","data":"{data}"}}]"#),
            )
            .await
            .map_err(|err| eyre!(err))?;
        assert_eq!(response, BlockProposalResponse::Valid);
        let hash = block.hash();
        self.rpc.submit_block(block).await?;
        self.wait_for_tip(expected_height, hash).await?;
        Ok(hash)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn configured_testnet() -> Result<()> {
    let _init_guard = zebra_test::init();
    let config: ZebradConfig = toml::from_str(include_str!("../nu8/local-testnet.toml"))?;
    assert!(!config.network.network.is_regtest());
    assert_ne!(config.network.network, Network::new_default_testnet());
    let genesis = zebra_test::vectors::BLOCK_TESTNET_GENESIS_BYTES
        .as_slice()
        .zcash_deserialize_into::<Block>()?;

    tokio::time::timeout(TEST_TIMEOUT, two_node_activation(config, Some(genesis)))
        .await
        .wrap_err("configured NU8 Testnet scenario timed out")?
}

#[tokio::test(flavor = "multi_thread")]
async fn regtest() -> Result<()> {
    let _init_guard = zebra_test::init();
    tokio::time::timeout(
        TEST_TIMEOUT,
        two_node_activation(regtest_config(false)?, None),
    )
    .await
    .wrap_err("NU8 Regtest scenario timed out")?
}

fn regtest_config(allow_unshielded_coinbase_spends: bool) -> Result<ZebradConfig> {
    regtest_config_with_checkpoints(allow_unshielded_coinbase_spends, None)
}

fn regtest_config_with_checkpoints(
    allow_unshielded_coinbase_spends: bool,
    checkpoints: Option<ConfiguredCheckpoints>,
) -> Result<ZebradConfig> {
    let network = Network::new_regtest(RegtestParameters {
        activation_heights: ConfiguredActivationHeights {
            canopy: Some(1),
            nu5: Some(2),
            nu6: Some(3),
            nu6_1: Some(4),
            nu6_2: Some(5),
            nu6_3: Some(6),
            nu7: Some(7),
            nu8: Some(ACTIVATION),
            ..Default::default()
        },
        should_allow_unshielded_coinbase_spends: Some(allow_unshielded_coinbase_spends),
        checkpoints,
        ..Default::default()
    });
    let mut config = os_assigned_rpc_port_config(false, &network)?;
    config.network.cache_dir = false.into();
    config.network.peerset_initial_target_size = 1;
    config.network.crawl_new_peer_interval = Duration::from_secs(5);
    config.mempool.debug_enable_at_height = Some(0);
    config.state.ephemeral = false;
    config.state.debug_skip_non_finalized_state_backup_task = true;

    Ok(config)
}

async fn two_node_activation(config: ZebradConfig, genesis: Option<Block>) -> Result<()> {
    let network = &config.network.network;
    assert!(network.disable_pow());
    assert_eq!(
        NetworkUpgrade::Nu8.activation_height(network),
        Some(Height(ACTIVATION))
    );
    assert_eq!(network.checkpoint_list().max_height(), Height(0));

    let a_state = testdir()?;
    let b_state = testdir()?;
    let a = Node::start(&config, a_state.path(), None).await?;
    let b = Node::start(&config, b_state.path(), Some(a.p2p)).await?;
    b.wait_for_peer().await?;
    if let Some(genesis) = genesis {
        assert_eq!(genesis.hash(), network.genesis_hash());
        // Configured Testnet has no built-in genesis insertion. Only A receives the fixture.
        a.rpc.submit_block(genesis).await?;
    }
    wait_for_mempool_activation(&a.rpc).await?;
    b.wait_for_tip(0, network.genesis_hash()).await?;
    wait_for_mempool_activation(&b.rpc).await?;
    b.assert_block(0, network.genesis_hash()).await?;

    a.rpc.generate(ACTIVATION - 2).await?;
    let shared = a.propose_and_submit(network, ACTIVATION - 1).await?;
    b.wait_for_tip(ACTIVATION - 1, shared).await?;

    // Restart B without peers or peer cache. Both nodes now extend the same parent independently.
    b.stop()?;
    let b = Node::start(&config, b_state.path(), None).await?;
    b.wait_for_tip(ACTIVATION - 1, shared).await?;
    wait_for_mempool_activation(&b.rpc).await?;
    let b_activation = b.rpc.generate(1).await?[0];
    let b_tip = b.propose_and_submit(network, ACTIVATION + 1).await?;

    let a_activation = a.propose_and_submit(network, ACTIVATION).await?;
    assert_ne!(
        a_activation, b_activation,
        "the two branches must diverge at NU8"
    );
    let a_tip = a.rpc.generate(2).await?[1];
    a.wait_for_tip(ACTIVATION + 2, a_tip).await?;
    b.wait_for_tip(ACTIVATION + 1, b_tip).await?;
    b.assert_block(ACTIVATION, b_activation).await?;

    // A restores its winning branch from disk, then dials the still-running B.
    // Regtest lists B's valid but different NU8 blocks as checkpoints. They must
    // not reject A's stored chain, because they are outside the sync checkpoint range.
    let restart_config = if network.is_regtest() {
        let checkpoints = ConfiguredCheckpoints::HeightsAndHashes(vec![
            (Height(0), network.genesis_hash()),
            (Height(ACTIVATION), b_activation),
            (Height(ACTIVATION + 1), b_tip),
        ]);
        regtest_config_with_checkpoints(false, Some(checkpoints))?
    } else {
        config.clone()
    };
    // B must replace blocks starting at activation without being restarted or fed blocks by RPC.
    a.stop()?;
    let a = Node::start(&restart_config, a_state.path(), Some(b.p2p)).await?;
    a.wait_for_tip(ACTIVATION + 2, a_tip).await?;
    a.wait_for_peer().await?;
    b.wait_for_tip(ACTIVATION + 2, a_tip).await?;
    b.assert_block(ACTIVATION, a_activation).await?;
    wait_for_mempool_activation(&a.rpc).await?;

    let final_tip = a.propose_and_submit(network, ACTIVATION + 3).await?;
    b.wait_for_tip(ACTIVATION + 3, final_tip).await?;
    a.rewind_and_restore(network, shared, ACTIVATION + 3, final_tip)
        .await?;

    // Bring up an empty observer after NU8. It must download the winning branch via P2P.
    b.stop()?;
    let fresh_state = testdir()?;
    let fresh = Node::start(&config, fresh_state.path(), Some(a.p2p)).await?;
    fresh.wait_for_tip(ACTIVATION + 3, final_tip).await?;
    fresh.assert_block(0, network.genesis_hash()).await?;
    fresh.assert_block(ACTIVATION, a_activation).await?;
    fresh.stop()?;
    a.stop()
}
