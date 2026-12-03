//! ZIP 248 wire and metadata integration.

use std::sync::Arc;

use zcash_protocol::{
    consensus::{BlockHeight, BranchId},
    value::Zatoshis,
};

use crate::{
    amount::Amount,
    block::{Block, Height, MAX_BLOCK_BYTES},
    serialization::{ZcashDeserialize, ZcashDeserializeWithContext, ZcashSerialize},
    transaction::{CoinbaseBundle, Hash, LockTime, Transaction, TxVersion, UnminedTxId},
    transparent::{Input, OutPoint, Output, Script},
};

// Coinbase from the Zakura interoperability corpus adapted to ZIP PR 1497 and
// pinned by librustzcash at a1c15b934debb68875ef7ab19a01249836a75eca.
const COINBASE: &str = concat!(
    "07000080385f756efbffffffc1c62d00020000a0eacdf7ffffffff0100601532080000000002000024",
    "000160153208000000001976a914000102030405060708090a0b0c0d0e0f1011121388ac010016",
    "c1c62d00902f500900000000301a1e0100000000000000",
);

#[test]
fn coinbase_vector_round_trips_and_matches_pinned_digests() {
    let wire = hex::decode(COINBASE).unwrap();
    let mut stream = wire.clone();
    stream.push(0x42);
    let mut reader = stream.as_slice();
    let tx = Transaction::zcash_deserialize(&mut reader).unwrap();
    assert_eq!(reader, &[0x42], "the next object in the stream is unread");
    let with_context =
        Transaction::zcash_deserialize_with_context(wire.as_slice(), &BranchId::Canopy).unwrap();
    let sdk =
        zcash_primitives::transaction::Transaction::read_and_validate_v7(wire.as_slice()).unwrap();
    let converted = Transaction::try_from(sdk).unwrap();
    let cloned = tx.clone();
    for tx in [&tx, &with_context, &converted, &cloned] {
        assert_eq!(tx.zcash_serialize_to_vec().unwrap(), wire);
        assert_eq!(tx.tx_version(), TxVersion::V7);
        assert_eq!(tx.version(), 7);
        assert_eq!(
            tx.network_upgrade(),
            Some(crate::parameters::NetworkUpgrade::Nu8)
        );
        assert_eq!(
            hex::encode(tx.hash().0),
            "928cbb46eeca5d708e928f5c8c12bbedb34fba9e2bf61d8c5acf2c7dfff14bb9",
        );
        assert_eq!(
            hex::encode(tx.auth_digest().unwrap().0),
            "d3a128d379cd32a6ec49acb8e5da337ed38e80c068fa0e33e4baf2786867241a",
        );
        assert!(matches!(tx.unmined_id(), UnminedTxId::Witnessed(_)));
    }

    let height = Height(3_000_001);
    assert!(tx.is_coinbase());
    assert!(!tx.is_valid_non_coinbase());
    assert!(!tx.has_transparent_inputs());
    assert!(tx.inputs().is_empty());
    assert_eq!(tx.raw_lock_time(), 0);
    assert_eq!(tx.coinbase_height(), Some(height));
    assert_eq!(tx.expiry_height(), Some(height));
    assert_eq!(tx.coinbase_data(), Some([].as_slice()));
    let bundle = tx.coinbase_bundle().unwrap();
    assert_eq!(u64::from(bundle.block_subsidy()), 156_250_000);
    assert_eq!(u64::from(bundle.lockbox_value()), 18_750_000);

    let mut block =
        Block::zcash_deserialize(zebra_test::vectors::BLOCK_MAINNET_GENESIS_BYTES.as_slice())
            .unwrap();
    block.transactions = vec![Arc::new(tx)];
    assert_eq!(block.coinbase_height(), Some(height));
}

#[test]
fn coinbase_wire_height_keeps_full_u32_and_metadata_survives_edit() {
    let output = Output::new(Amount::try_from(10).unwrap(), Script::new(&[0x51]));
    let coinbase = CoinbaseBundle::from_parts(
        BlockHeight::from_u32(u32::MAX),
        Zatoshis::from_u64(10).unwrap(),
        Zatoshis::ZERO,
        vec![0xaa, 0xbb],
        vec![],
        None,
    )
    .unwrap();
    let tx = Transaction::test_v7_coinbase(coinbase.clone(), vec![output.clone()], Amount::zero());
    assert_eq!(
        tx.coinbase_height(),
        None,
        "Zebra's chain-height limit is separate"
    );
    assert_eq!(tx.expiry_height().unwrap().0, u32::MAX);
    assert_eq!(
        u32::from(tx.coinbase_bundle().unwrap().block_height()),
        u32::MAX
    );
    assert_eq!(tx.coinbase_data(), Some([0xaa, 0xbb].as_slice()));
    assert!(!tx.is_valid_non_coinbase());

    let edited = tx.clone().with_transparent_outputs(vec![output]);
    assert!(edited
        .value_pool_deltas()
        .iter()
        .eq(tx.value_pool_deltas().iter()));
    assert_eq!(edited.coinbase_bundle(), Some(&coinbase));
    assert_eq!(
        edited.zcash_serialize_to_vec().unwrap(),
        tx.zcash_serialize_to_vec().unwrap(),
    );
    let mut wrong_height = edited;
    wrong_height.set_expiry_height(Height::MAX);
    assert_eq!(wrong_height.coinbase_bundle(), Some(&coinbase));
    let wrong_height_wire = wrong_height.zcash_serialize_to_vec().unwrap();
    assert!(Transaction::zcash_deserialize(wrong_height_wire.as_slice()).is_err());
}

#[test]
fn transparent_lock_time_and_witnessed_id_are_preserved() {
    let input = Input::PrevOut {
        outpoint: OutPoint {
            hash: Hash([1; 32]),
            index: 0,
        },
        unlock_script: Script::new(&[]),
        sequence: 0,
    };
    let outputs = vec![Output::new(
        Amount::try_from(10).unwrap(),
        Script::new(&[0x51]),
    )];
    let lock_time = LockTime::Height(Height(30));
    let tx = Transaction::test_v7(
        vec![input.clone()],
        outputs,
        lock_time,
        Height(100),
        Amount::try_from(1).unwrap(),
    );
    assert_eq!(tx.coinbase_height(), None);
    assert_eq!(tx.coinbase_data(), None);
    assert!(tx.is_valid_non_coinbase());
    assert_eq!(tx.raw_lock_time(), 30);
    assert_eq!(tx.lock_time(), Some(lock_time));
    assert_eq!(
        i64::from(tx.value_pool_deltas().transparent_value().unwrap()),
        1
    );
    assert_eq!(u64::from(tx.value_pool_deltas().fee().unwrap()), 1);

    let Input::PrevOut {
        outpoint, sequence, ..
    } = input
    else {
        unreachable!()
    };
    let changed = tx.clone().with_transparent_inputs(vec![Input::PrevOut {
        outpoint,
        unlock_script: Script::new(&[0x51]),
        sequence,
    }]);
    assert_eq!(changed, tx, "transaction equality still compares effects");
    assert_ne!(
        changed.unmined_id(),
        tx.unmined_id(),
        "witnessed IDs also commit to scripts"
    );
    assert!(changed
        .value_pool_deltas()
        .iter()
        .eq(tx.value_pool_deltas().iter()));
    let bytes = changed.zcash_serialize_to_vec().unwrap();
    let decoded = Transaction::zcash_deserialize(bytes.as_slice()).unwrap();
    assert_eq!(decoded.unmined_id(), changed.unmined_id());
    assert_eq!(decoded.raw_lock_time(), changed.raw_lock_time());

    let mut invalid_expiry = decoded;
    invalid_expiry.set_expiry_height(Height::MAX);
    let bytes = invalid_expiry.zcash_serialize_to_vec().unwrap();
    assert!(Transaction::zcash_deserialize(bytes.as_slice()).is_err());
}

#[test]
fn full_validator_rejects_unsupported_and_noncanonical_wire_entries() {
    let wire = hex::decode(COINBASE).unwrap();
    let rejects = |bytes: &[u8]| assert!(Transaction::zcash_deserialize(bytes).is_err());

    for end in 0..wire.len() {
        rejects(&wire[..end]);
    }

    let mut invalid = wire.clone();
    invalid[8..12].copy_from_slice(&u32::from(BranchId::Nu6_3).to_le_bytes());
    rejects(&invalid);

    let mut invalid = wire.clone();
    // The delta count is followed by entries of (type, variant, 8-byte amount).
    invalid.swap(17, 27);
    rejects(&invalid); // decreasing keys
    invalid[17] = invalid[27];
    rejects(&invalid); // duplicate keys

    let mut invalid = wire.clone();
    invalid[19..27].fill(0);
    rejects(&invalid); // zero deltas must be omitted

    for (bundle_type, variant) in [(0, 1), (6, 0), (99, 0)] {
        // Add a delta of +1 with an unsupported key, leaving everything else unchanged.
        let mut invalid = wire.clone();
        let index = if bundle_type == 0 { 17 } else { 37 };
        let delta = [bundle_type, variant, 1, 0, 0, 0, 0, 0, 0, 0];
        if bundle_type == 0 {
            invalid.splice(index..index + delta.len(), delta);
        } else {
            invalid[16] += 1;
            invalid.splice(index..index, delta);
        }
        rejects(&invalid);
    }

    let mut invalid = wire.clone();
    let auth_start = invalid.len() - 1;
    invalid.truncate(auth_start);
    invalid.extend([1, 1, 0, 1, 0xff]); // coinbase authorization is prohibited
    rejects(&invalid);

    let mut invalid = wire[..38].to_vec();
    let oversized = u32::try_from(MAX_BLOCK_BYTES + 1).unwrap();
    invalid.extend([0, 0, 0xfe]);
    invalid.extend(oversized.to_le_bytes());
    rejects(&invalid); // size claim is rejected before allocating a bundle

    let mut invalid = wire[..16].to_vec();
    invalid.extend([0xfe, 0, 0, 0, 2]); // claimed map count with no entries
    rejects(&invalid);
}
