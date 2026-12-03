use std::sync::Arc;

use crate::{
    block::{
        Block,
        Commitment::{self, ChainHistoryActivationReserved},
    },
    history_tree::NonEmptyHistoryTree,
    parameters::{test_networks, Network, NetworkUpgrade},
    primitives::zcash_history::BlockCommitmentTreeRoots,
    sapling,
    serialization::ZcashDeserializeInto,
};

use color_eyre::eyre;
use eyre::Result;

/// Test the history tree using the activation block of a network upgrade
/// and its next block.
///
/// This test is very similar to the zcash_history test in
/// zebra-chain/src/primitives/zcash_history/tests/vectors.rs, but with the
/// higher level API.
#[test]
fn push_and_prune() -> Result<()> {
    for network in test_networks::public() {
        push_and_prune_for_network_upgrade(network.clone(), NetworkUpgrade::Heartwood)?;
        push_and_prune_for_network_upgrade(network, NetworkUpgrade::Canopy)?;
    }
    Ok(())
}

fn push_and_prune_for_network_upgrade(
    network: Network,
    network_upgrade: NetworkUpgrade,
) -> Result<()> {
    let (blocks, sapling_roots) = network.block_sapling_roots_map();

    let height = network_upgrade.activation_height(&network).unwrap().0;

    // Load first block (activation block of the given network upgrade)
    let first_block = Arc::new(
        blocks
            .get(&height)
            .expect("test vector exists")
            .zcash_deserialize_into::<Block>()
            .expect("block is structurally valid"),
    );

    // Check its commitment
    let first_commitment = first_block.commitment(&network)?;
    if network_upgrade == NetworkUpgrade::Heartwood {
        // Heartwood is the only upgrade that has a reserved value.
        // (For other upgrades we could compare with the expected commitment,
        // but we haven't calculated them.)
        assert_eq!(first_commitment, ChainHistoryActivationReserved);
    }

    // Build initial history tree with only the first block
    let first_sapling_root =
        sapling::tree::Root::try_from(**sapling_roots.get(&height).expect("test vector exists"))?;
    let mut tree = NonEmptyHistoryTree::from_block(
        &network,
        first_block,
        BlockCommitmentTreeRoots {
            sapling: &first_sapling_root,
            orchard: &Default::default(),
            ironwood: &Default::default(),
        },
    )?;

    assert_eq!(tree.size(), 1);
    assert_eq!(tree.peaks().len(), 1);
    assert_eq!(tree.current_height().0, height);

    // Compute root hash of the history tree, which will be included in the next block
    let first_root = tree.hash();

    // Load second block (activation + 1)
    let second_block = Arc::new(
        blocks
            .get(&(height + 1))
            .expect("test vector exists")
            .zcash_deserialize_into::<Block>()
            .expect("block is structurally valid"),
    );

    // Check its commitment
    let second_commitment = second_block.commitment(&network)?;
    assert_eq!(second_commitment, Commitment::ChainHistoryRoot(first_root));

    // Append second block to history tree
    let second_sapling_root = sapling::tree::Root::try_from(
        **sapling_roots
            .get(&(height + 1))
            .expect("test vector exists"),
    )?;
    tree.push(
        second_block,
        BlockCommitmentTreeRoots {
            sapling: &second_sapling_root,
            orchard: &Default::default(),
            ironwood: &Default::default(),
        },
    )
    .unwrap();

    // Adding a second block will produce a 3-node tree (one parent and two leaves).
    assert_eq!(tree.size(), 3);
    // The tree must have been pruned, resulting in a single peak (the parent).
    assert_eq!(tree.peaks().len(), 1);
    assert_eq!(tree.current_height().0, height + 1);

    Ok(())
}

/// Test the history tree works during a network upgrade using the block
/// of a network upgrade and the previous block from the previous upgrade.
#[test]
fn upgrade() -> Result<()> {
    // The history tree only exists Hearwood-onward, and the only upgrade for which
    // we have vectors since then is Canopy. Therefore, only test the Heartwood->Canopy upgrade.
    for network in test_networks::public() {
        upgrade_for_network_upgrade(network, NetworkUpgrade::Canopy)?;
    }
    Ok(())
}

#[cfg(zcash_unstable = "nu8")]
#[test]
fn nu8_resets_and_restores_the_ironwood_history_tree() -> Result<()> {
    use crate::{
        block::Height,
        history_tree::InnerHistoryTree,
        parameters::testnet::ConfiguredActivationHeights,
        transaction::{LockTime, Transaction},
        transparent,
    };
    use NetworkUpgrade::{Nu7, Nu8};

    let network = test_networks::with_activations(ConfiguredActivationHeights {
        nu7: Some(10),
        nu8: Some(20),
        ..Default::default()
    });
    let fixture: Block =
        zebra_test::vectors::BLOCK_MAINNET_GENESIS_BYTES.zcash_deserialize_into()?;
    let block = |height: u32, upgrade| {
        let height = Height(height);
        Arc::new(Block {
            header: fixture.header.clone(),
            transactions: vec![Arc::new(Transaction::test_v5(
                upgrade,
                vec![transparent::Input::Coinbase {
                    height,
                    data: vec![0],
                    sequence: u32::MAX,
                }],
                vec![],
                LockTime::unlocked(),
                height,
            ))],
        })
    };
    let roots = BlockCommitmentTreeRoots {
        sapling: &Default::default(),
        orchard: &Default::default(),
        ironwood: &Default::default(),
    };
    let mut tree = NonEmptyHistoryTree::from_block(&network, block(18, Nu7), roots)?;
    tree.push(block(19, Nu7), roots)?;
    assert_eq!(tree.size(), 3);

    let activation = block(20, Nu8);
    assert!(matches!(
        activation.commitment(&network)?,
        Commitment::ChainHistoryBlockTxAuthCommitment(_),
    ));
    tree.push(activation, roots)?;
    assert_eq!(tree.size(), 1);
    assert!(matches!(&tree.inner, InnerHistoryTree::IronwoodOnward(_)));

    tree.push(block(21, Nu8), roots)?;
    let restored = NonEmptyHistoryTree::from_cache(
        &network,
        tree.size(),
        tree.peaks().clone(),
        tree.current_height(),
    )?;
    assert!(matches!(
        &restored.inner,
        InnerHistoryTree::IronwoodOnward(_)
    ));
    assert_eq!(restored.current_height(), Height(21));
    assert_eq!(restored.hash(), tree.hash());
    Ok(())
}

fn upgrade_for_network_upgrade(network: Network, network_upgrade: NetworkUpgrade) -> Result<()> {
    let (blocks, sapling_roots) = network.block_sapling_roots_map();

    let height = network_upgrade.activation_height(&network).unwrap().0;

    // Load previous block (the block before the activation block of the given network upgrade)
    let block_prev = Arc::new(
        blocks
            .get(&(height - 1))
            .expect("test vector exists")
            .zcash_deserialize_into::<Block>()
            .expect("block is structurally valid"),
    );

    // Build a history tree with only the previous block (activation height - 1)
    // This tree will not match the actual tree (which has all the blocks since the previous
    // network upgrade), so we won't be able to check if its root is correct.
    let sapling_root_prev =
        sapling::tree::Root::try_from(**sapling_roots.get(&height).expect("test vector exists"))?;
    let mut tree = NonEmptyHistoryTree::from_block(
        &network,
        block_prev,
        BlockCommitmentTreeRoots {
            sapling: &sapling_root_prev,
            orchard: &Default::default(),
            ironwood: &Default::default(),
        },
    )?;

    assert_eq!(tree.size(), 1);
    assert_eq!(tree.peaks().len(), 1);
    assert_eq!(tree.current_height().0, height - 1);

    // Load block of the activation height
    let activation_block = Arc::new(
        blocks
            .get(&height)
            .expect("test vector exists")
            .zcash_deserialize_into::<Block>()
            .expect("block is structurally valid"),
    );

    // Append block to history tree. This must trigger a upgrade of the tree,
    // which should be recreated.
    let activation_sapling_root = sapling::tree::Root::try_from(
        **sapling_roots
            .get(&(height + 1))
            .expect("test vector exists"),
    )?;
    tree.push(
        activation_block,
        BlockCommitmentTreeRoots {
            sapling: &activation_sapling_root,
            orchard: &Default::default(),
            ironwood: &Default::default(),
        },
    )
    .unwrap();

    // Check if the tree has a single node, i.e. it has been recreated.
    assert_eq!(tree.size(), 1);
    assert_eq!(tree.peaks().len(), 1);
    assert_eq!(tree.current_height().0, height);

    Ok(())
}
