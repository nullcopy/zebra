//! Two-node acceptance for an SDK-built, signed v7 transparent transaction.

use std::{convert::Infallible, time::Duration};

use color_eyre::eyre::{eyre, Context, Result};
use secp256k1::SecretKey;
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
    TxVersion,
};
use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};
use zcash_transparent::{
    address::TransparentAddress,
    builder::TransparentSigningSet,
    bundle::{OutPoint, TxOut},
};
use zebra_chain::{
    block::Height,
    parameters::Network,
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::Transaction,
    transparent::{self, MIN_TRANSPARENT_COINBASE_MATURITY},
};
use zebra_node_services::rpc_client::RpcRequestClient;
use zebra_rpc::{methods::SendRawTransactionResponse, server::error::LegacyCode};

use super::{
    regtest_config, testdir, wait_for_mempool_activation, MiningRpcMethods, Node, ACTIVATION,
    SYNC_TIMEOUT, TEST_TIMEOUT,
};

/// Public test key; never use it on a shared network.
const MINER_SECRET: [u8; 32] = [0x42; 32];

#[tokio::test(flavor = "multi_thread")]
async fn regtest_signed_spend() -> Result<()> {
    let _init_guard = zebra_test::init();
    tokio::time::timeout(TEST_TIMEOUT, signed_spend())
        .await
        .wrap_err("NU8 transparent transaction scenario timed out")?
}

async fn signed_spend() -> Result<()> {
    let mut config = regtest_config(true)?;
    config.state.ephemeral = false;
    config.state.debug_skip_non_finalized_state_backup_task = true;
    // Keep the startup endpoint messages without filling the child log pipe
    // while mining the maturity history over RPC.
    config.tracing.filter =
        Some("warn,zebra_network::peer_set::initialize=info,zebra_rpc::server=info".to_owned());
    let network = &config.network.network;

    let secret = SecretKey::from_secret_bytes(MINER_SECRET)?;
    let mut keys = TransparentSigningSet::new();
    let public = keys.add_key(secret);
    let TransparentAddress::PublicKeyHash(pkh) = TransparentAddress::from_pubkey(&public) else {
        unreachable!("a public key always yields a P2PKH address");
    };
    let miner = transparent::Address::from_pub_key_hash(network.kind(), pkh);
    config.mining.miner_address = Some(miner.to_string().parse()?);

    let a_state = testdir()?;
    let b_state = testdir()?;
    let a = Node::start(&config, a_state.path(), None).await?;
    wait_for_mempool_activation(&a.rpc).await?;

    // Fund the transaction from the NU8 activation block's actual v7 coinbase. Use
    // bounded batches so generating the maturity history does not need a long RPC.
    let spend_height = ACTIVATION + MIN_TRANSPARENT_COINBASE_MATURITY;
    let tip_height = spend_height - 1;
    let early_tip = {
        let mut remaining = tip_height - 1;
        loop {
            let count = remaining.min(5);
            let hashes = a.rpc.generate(count).await?;
            assert_eq!(hashes.len(), usize::try_from(count)?);
            remaining -= count;
            if remaining == 0 {
                break *hashes
                    .last()
                    .expect("the final batch has at least one block");
            }
        }
    };
    a.wait_for_tip(tip_height - 1, early_tip).await?;
    let funding = a.block_at(ACTIVATION).await?;
    let coinbase = &funding.transactions[0];
    assert!(coinbase.is_coinbase());
    assert_eq!(coinbase.version(), 7);
    let raw = build_spend(network, spend_height, &keys, public, miner, coinbase)?;
    let tx = raw.as_slice().zcash_deserialize_into::<Transaction>()?;
    assert_eq!(tx.version(), 7);
    assert!(!tx.is_coinbase());
    assert_eq!(tx.zcash_serialize_to_vec()?, raw);
    assert_rejected(
        &a.rpc,
        &raw,
        LegacyCode::Verify,
        Some("immature transparent coinbase spend"),
    )
    .await?;
    let tip_hash = a.rpc.generate(1).await?[0];
    a.wait_for_tip(tip_height, tip_hash).await?;

    let b = Node::start(&config, b_state.path(), Some(a.p2p)).await?;
    b.wait_for_peer().await?;
    b.wait_for_tip(tip_height, tip_hash).await?;
    wait_for_mempool_activation(&b.rpc).await?;

    // A malformed header and a well-formed transaction with a disallowed signature hash
    // type must both return node-generated RPC errors, not transport failures.
    assert_rejected(&a.rpc, &raw[..4], LegacyCode::Deserialization, None).await?;
    let wrong_signature = wrong_hash_type(&tx, &raw)?;
    assert_rejected(
        &a.rpc,
        &wrong_signature,
        LegacyCode::Verify,
        Some("SIGHASH_ALL"),
    )
    .await?;
    a.wait_for_tip(tip_height, tip_hash).await?;
    wait_for_mempool(&a.rpc, &[]).await?;
    wait_for_mempool(&b.rpc, &[]).await?;

    let response: SendRawTransactionResponse = a
        .rpc
        .json_result_from_call("sendrawtransaction", raw_transaction_params(&raw))
        .await
        .map_err(|err| eyre!(err))?;
    assert_eq!(response, SendRawTransactionResponse::new(tx.hash()));
    let expected_mempool = [tx.hash().to_string()];
    wait_for_mempool(&a.rpc, &expected_mempool).await?;
    // The valid transaction is sent only to A. The block is built on B.
    wait_for_mempool(&b.rpc, &expected_mempool).await?;

    let (candidate, height) = b.rpc.block_from_template(network).await?;
    assert_eq!(height, Height(spend_height));
    assert_eq!(candidate.transactions.len(), 2);
    assert_eq!(candidate.transactions[1].zcash_serialize_to_vec()?, raw);
    let mined = b.submit_proposal(candidate, spend_height).await?;
    a.wait_for_tip(spend_height, mined).await?;
    for node in [&a, &b] {
        let mined_block = node.block_at(spend_height).await?;
        assert_eq!(mined_block.hash(), mined);
        assert_eq!(mined_block.transactions[1].zcash_serialize_to_vec()?, raw);
        wait_for_mempool(&node.rpc, &[]).await?;
    }
    let spent = tx
        .spent_outpoints()
        .next()
        .expect("the fixture spends one transparent coinbase output");
    let created = transparent::OutPoint {
        hash: tx.hash(),
        index: 0,
    };
    assert_utxo(&b.rpc, spent, false).await?;
    assert_utxo(&b.rpc, created, true).await?;

    // Restore the mined spend from disk, then roll its block out and back in.
    b.stop()?;
    let b = Node::start(&config, b_state.path(), None).await?;
    b.wait_for_tip(spend_height, mined).await?;
    assert_eq!(
        b.block_at(spend_height).await?.transactions[1].zcash_serialize_to_vec()?,
        raw
    );
    assert_utxo(&b.rpc, spent, false).await?;
    assert_utxo(&b.rpc, created, true).await?;

    let params = serde_json::to_string(&[mined.to_string()])?;
    b.rpc
        .json_result_from_call::<()>("invalidateblock", &params)
        .await
        .map_err(|err| eyre!(err))?;
    b.wait_for_tip(tip_height, tip_hash).await?;
    assert_utxo(&b.rpc, spent, true).await?;
    assert_utxo(&b.rpc, created, false).await?;
    let reconsidered: Vec<zebra_chain::block::Hash> = b
        .rpc
        .json_result_from_call("reconsiderblock", &params)
        .await
        .map_err(|err| eyre!(err))?;
    assert!(reconsidered.contains(&mined));
    b.wait_for_tip(spend_height, mined).await?;
    assert_utxo(&b.rpc, spent, false).await?;
    assert_utxo(&b.rpc, created, true).await?;
    b.stop()?;
    a.stop()
}

async fn assert_utxo(
    rpc: &RpcRequestClient,
    outpoint: transparent::OutPoint,
    present: bool,
) -> Result<()> {
    let output: serde_json::Value = rpc
        .json_result_from_call(
            "gettxout",
            format!(r#"["{}",{},false]"#, outpoint.hash, outpoint.index),
        )
        .await
        .map_err(|err| eyre!(err))?;
    assert_eq!(!output.is_null(), present, "UTXO {outpoint:?}: {output}");
    Ok(())
}

fn build_spend(
    network: &Network,
    height: u32,
    keys: &TransparentSigningSet,
    public: secp256k1::PublicKey,
    miner: transparent::Address,
    coinbase: &Transaction,
) -> Result<Vec<u8>> {
    let (index, output) = coinbase
        .outputs()
        .into_iter()
        .enumerate()
        .find(|(_, output)| output.lock_script == miner.script())
        .ok_or_else(|| eyre!("activation coinbase has no output to the fixture key"))?;
    let value = Zatoshis::try_from(output.value())?;
    let height = BlockHeight::from_u32(height);
    let fee = zip317::minimum_fee(network, height);
    let payout = (value - fee).ok_or_else(|| eyre!("coinbase output does not cover the fee"))?;
    let mut builder = Builder::new(
        network.clone(),
        height,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .map_err(|err| eyre!("could not select v7: {err}"))?;
    builder.add_transparent_p2pkh_input(
        public,
        OutPoint::new(coinbase.hash().0, u32::try_from(index)?),
        TxOut::new(value, output.lock_script.into()),
    )?;
    builder.add_transparent_output(&TransparentAddress::PublicKeyHash([0x53; 20]), payout)?;
    let prover = zebra_consensus::sapling_prover();
    let signed = builder
        .build(
            keys,
            &[],
            &[],
            rand::rng(),
            prover,
            prover,
            &zip317::FeeRule::standard(),
        )
        .map_err(|err| eyre!("could not build and sign v7 spend: {err:?}"))?;
    let mut raw = Vec::new();
    signed.transaction().write(&mut raw)?;
    Ok(raw)
}

fn raw_transaction_params(raw: &[u8]) -> String {
    format!(r#"["{}"]"#, hex::encode(raw))
}

fn wrong_hash_type(tx: &Transaction, raw: &[u8]) -> Result<Vec<u8>> {
    let inputs = tx.inputs();
    let [transparent::Input::PrevOut { unlock_script, .. }] = inputs.as_slice() else {
        return Err(eyre!("expected one P2PKH spend"));
    };
    let script = unlock_script.as_raw_bytes();
    // A P2PKH unlocking script directly pushes the DER signature plus its hash
    // type byte, followed by a second push for the public key.
    let hash_type_index = usize::from(script[0]);
    assert_eq!(script[hash_type_index], 0x01, "SDK signs with SIGHASH_ALL");
    let positions: Vec<_> = raw
        .windows(script.len())
        .enumerate()
        .filter_map(|(offset, bytes)| (bytes == script).then_some(offset))
        .collect();
    let [offset] = positions.as_slice() else {
        return Err(eyre!(
            "unlocking script must appear exactly once on the wire"
        ));
    };
    let mut mutated = raw.to_vec();
    mutated[offset + hash_type_index] = 0x02; // SIGHASH_NONE is not allowed in v7.
    let invalid = mutated.as_slice().zcash_deserialize_into::<Transaction>()?;
    assert_eq!(invalid.hash(), tx.hash());
    assert_ne!(invalid.auth_digest(), tx.auth_digest());
    Ok(mutated)
}

async fn assert_rejected(
    rpc: &RpcRequestClient,
    raw: &[u8],
    expected: LegacyCode,
    reason: Option<&str>,
) -> Result<()> {
    let response: serde_json::Value = serde_json::from_str(
        &rpc.text_from_call("sendrawtransaction", raw_transaction_params(raw))
            .await?,
    )?;
    assert_eq!(
        response["error"]["code"].as_i64(),
        Some(i64::from(i32::from(expected))),
        "expected a JSON-RPC rejection: {response}"
    );
    if let Some(reason) = reason {
        assert!(
            response["error"].to_string().contains(reason),
            "expected rejection reason {reason}: {response}"
        );
    }
    Ok(())
}

async fn wait_for_mempool(rpc: &RpcRequestClient, expected: &[String]) -> Result<()> {
    let mut last: Vec<String> = Vec::new();
    tokio::time::timeout(SYNC_TIMEOUT, async {
        loop {
            last = rpc
                .json_result_from_call("getrawmempool", "[]")
                .await
                .map_err(|err| eyre!(err))?;
            if last.as_slice() == expected {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .wrap_err_with(|| format!("expected mempool {expected:?}; last observed: {last:?}"))?
}
