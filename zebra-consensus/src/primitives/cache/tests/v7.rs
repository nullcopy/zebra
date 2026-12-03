//! Verification and cache tests for a mixed transaction with real ZIP 248 proofs and signatures.

use std::{convert::Infallible, sync::Arc, time::Duration};

use orchard::{
    keys::{FullViewingKey, Scope, SpendAuthorizingKey, SpendingKey},
    note::{NoteVersion, RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath as OrchardPath},
};
use sapling_crypto::{zip32::ExtendedSpendingKey, MerklePath, Node, Rseed};
use tower::ServiceExt;
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317::FeeRule,
};
use zcash_protocol::{memo::MemoBytes, value::Zatoshis};
use zcash_transparent::{
    address::TransparentAddress, builder::TransparentSigningSet, bundle::OutPoint,
};
use zebra_chain::{
    amount::Amount,
    parameters::{testnet::ConfiguredActivationHeights, Network, NetworkUpgrade},
    serialization::{ZcashDeserialize, ZcashSerialize},
    transaction::{
        HashType, SigHasher, Transaction, TransparentSigningKey, TxVersion, UnminedTxId, WtxId,
    },
    transparent,
};
use zebra_script::CachedFfiTransaction;

use crate::{
    error::TransactionError,
    primitives::{halo2, sapling},
    BoxError,
};

use super::super::CachedItem;

/// Builds a signed transaction spending two transparent UTXOs, two Sapling notes and one
/// Orchard note, and paying Sapling, Ironwood and transparent outputs.
pub(crate) fn mixed_transaction() -> (Transaction, Vec<transparent::Output>) {
    let network = Network::new_regtest(
        ConfiguredActivationHeights {
            nu5: Some(1),
            nu6: Some(1),
            nu6_1: Some(1),
            nu6_2: Some(1),
            nu6_3: Some(1),
            nu7: Some(1),
            nu8: Some(2),
            ..Default::default()
        }
        .into(),
    );

    let sapling_key = ExtendedSpendingKey::master(&[1; 32]).unwrap();
    let sapling_fvk = sapling_key.to_diversifiable_full_viewing_key();
    let sapling_recipient = sapling_fvk.default_address().1;
    let sapling_notes = [2, 3].map(|seed| {
        sapling_recipient.create_note(
            sapling_crypto::value::NoteValue::from_raw(30_000),
            Rseed::AfterZip212([seed; 32]),
        )
    });
    let cmus = sapling_notes
        .each_ref()
        .map(|note| Node::from_cmu(&note.cmu()));
    // These are neighboring leaves, so the paths differ only in the sibling at level zero.
    let sapling_paths = [0, 1].map(|index| {
        let mut siblings = vec![Node::from_bytes([0; 32]).unwrap(); 32];
        siblings[0] = cmus[1 - index];
        MerklePath::from_parts(siblings, u64::try_from(index).unwrap().into()).unwrap()
    });
    let sapling_anchor = sapling_paths[0].root(cmus[0]).into();

    let orchard_key = SpendingKey::from_bytes([7; 32]).unwrap();
    let orchard_fvk = FullViewingKey::from(&orchard_key);
    let orchard_recipient = orchard_fvk.address_at(0u32, Scope::External);
    let rho = Rho::from_bytes(&[1; 32]).unwrap();
    let rseed = (0..=u8::MAX)
        .find_map(|seed| RandomSeed::from_bytes([seed; 32], &rho).into_option())
        .expect("at least one test rseed is valid");
    let orchard_note = orchard::Note::from_parts(
        orchard_recipient,
        orchard::value::NoteValue::from_raw(100_000),
        rho,
        rseed,
        NoteVersion::V2,
    )
    .unwrap();
    let zero = MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();
    let orchard_path = OrchardPath::from_parts(0, [zero; 32]);
    let orchard_anchor = orchard_path.root(orchard_note.commitment().into());

    let mut builder = Builder::new(
        network,
        3u32.into(),
        BuildConfig::Standard {
            sapling_anchor: Some(sapling_anchor),
            orchard_anchor: Some(orchard_anchor),
            ironwood_anchor: Some(orchard::Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    builder
        .propose_version::<Infallible>(TxVersion::V7)
        .unwrap();
    for (note, path) in sapling_notes.into_iter().zip(sapling_paths) {
        builder
            .add_sapling_spend::<Infallible>(sapling_fvk.fvk().clone(), note, path)
            .unwrap();
    }
    builder
        .add_sapling_output::<Infallible>(
            Some(sapling_fvk.fvk().ovk),
            sapling_recipient,
            Zatoshis::const_from_u64(30_000),
            MemoBytes::empty(),
        )
        .unwrap();
    builder
        .add_orchard_spend::<Infallible>(orchard_fvk, orchard_note, orchard_path)
        .unwrap();
    builder
        .add_ironwood_output::<Infallible>(
            None,
            orchard_recipient,
            Zatoshis::const_from_u64(80_000),
            MemoBytes::empty(),
        )
        .unwrap();

    let key = TransparentSigningKey::random();
    let mut signing_set = TransparentSigningSet::new();
    let pubkey = key.add_to_signing_set(&mut signing_set);
    let address = TransparentAddress::from_pubkey(&pubkey);
    let script: zcash_transparent::address::Script = address.script().into();
    let previous_outputs = [(1, 80_000), (2, 120_000)]
        .map(|(tag, amount)| {
            let output = transparent::Output::new(
                Amount::try_from(amount).unwrap(),
                transparent::Script::new(&script.0 .0),
            );
            builder
                .add_transparent_p2pkh_input(
                    pubkey,
                    OutPoint::new([tag; 32], 0),
                    (&output).try_into().unwrap(),
                )
                .unwrap();
            output
        })
        .to_vec();

    let fee_rule = FeeRule::standard();
    let fee = builder.get_fee(&fee_rule).unwrap();
    // One P2PKH output does not increase the ZIP 317 action count of two P2PKH inputs.
    let output_value = (Zatoshis::const_from_u64(250_000) - fee).unwrap();
    builder
        .add_transparent_output(&address, output_value)
        .unwrap();
    let prover = sapling::prover();
    let built = builder
        .build(
            &signing_set,
            &[sapling_key],
            &[SpendAuthorizingKey::from(&orchard_key)],
            rand::rng(),
            prover,
            prover,
            &fee_rule,
        )
        .expect("build v7 with real Groth16 and Halo2 proofs");
    let mut bytes = Vec::new();
    built.transaction().write(&mut bytes).unwrap();
    (
        Transaction::zcash_deserialize(bytes.as_slice()).unwrap(),
        previous_outputs,
    )
}

fn witnessed_id(tx: &Transaction) -> WtxId {
    match tx.unmined_id() {
        UnminedTxId::Witnessed(id) => id,
        other => panic!("expected witnessed v7 ID, got {other:?}"),
    }
}

fn replace_wire_field<const N: usize>(
    tx: &Transaction,
    old: [u8; N],
    replacement: [u8; N],
) -> Transaction {
    let mut bytes = tx.zcash_serialize_to_vec().unwrap();
    let mut offsets = bytes
        .windows(N)
        .enumerate()
        .filter_map(|(offset, field)| (field == old).then_some(offset));
    let offset = offsets
        .next()
        .expect("the field is present in the wire encoding");
    assert_eq!(offsets.next(), None, "the fixture field must be unique");
    bytes[offset..offset + N].copy_from_slice(&replacement);
    Transaction::zcash_deserialize(bytes.as_slice()).expect("the replacement has a valid encoding")
}

/// Changes one bundle's binding signature in the wire authorization data.
pub(crate) fn mutate_binding_signature(tx: &Transaction, signature: [u8; 64]) -> Transaction {
    let mut mutated = signature;
    mutated[32] ^= 1;
    replace_wire_field(tx, signature, mutated)
}

async fn verify_halo2_single(item: halo2::Item) -> Result<(), BoxError> {
    tokio::task::spawn_blocking(move || item.verify_single(&halo2::VERIFYING_KEY_NU6_3_ONWARD))
        .await?
        .then_some(())
        .ok_or_else(|| TransactionError::Halo2VerificationFailed.into())
}

#[tokio::test(flavor = "multi_thread")]
async fn v7_mixed_bundles_use_complete_signature_and_cache_contexts() {
    tokio::time::timeout(Duration::from_secs(600), async {
        let (tx, outputs) = tokio::task::spawn_blocking(mixed_transaction)
            .await
            .unwrap();
        let wtx_id = witnessed_id(&tx);
        let checks = CachedFfiTransaction::new(
            Arc::new(tx.clone()),
            Arc::new(outputs.clone()),
            NetworkUpgrade::Nu8,
        )
        .unwrap();
        for index in 0..outputs.len() {
            checks
                .is_valid(index)
                .expect("the v7 transparent P2PKH signature is valid");
        }

        let hasher = checks.sighasher();
        assert!(hasher.try_sighash(HashType::ALL, None).is_err());
        assert!(hasher
            .try_sighash(HashType::NONE, Some((0, vec![])))
            .is_err());
        for index in [outputs.len(), usize::from(u16::MAX) + 1] {
            assert!(hasher
                .try_sighash(HashType::ALL, Some((index, vec![])))
                .is_err());
        }
        assert!(SigHasher::new(&tx, NetworkUpgrade::Nu8, Arc::new(vec![])).is_err());

        let (spends, sapling_binding) = hasher.v7_sapling_sighashes().unwrap();
        let (orchard_actions, orchard_binding) = hasher.v7_orchard_sighashes().unwrap();
        let (ironwood_actions, ironwood_binding) = hasher.v7_ironwood_sighashes().unwrap();
        assert_eq!(spends.len(), 2);
        assert!(orchard_actions.len() >= 2);
        assert_eq!(
            orchard_actions.len(),
            ironwood_actions.len(),
            "pool swaps must preserve the count"
        );

        let sapling_bundle = hasher.sapling_bundle().unwrap();
        let orchard_bundle = hasher.orchard_bundle().unwrap();
        let ironwood_bundle = hasher.ironwood_bundle().unwrap();
        let sapling_item = sapling::Item::new_v7(
            sapling_bundle.clone(),
            spends.clone(),
            sapling_binding,
            wtx_id,
        );
        let orchard_item = halo2::Item::new_v7(
            orchard_bundle.clone(),
            orchard_actions.clone(),
            orchard_binding,
            wtx_id,
        );
        let ironwood_item = halo2::Item::new_v7(
            ironwood_bundle.clone(),
            ironwood_actions.clone(),
            ironwood_binding,
            wtx_id,
        );

        let sapling_cache = sapling::VERIFIER.isolated();
        let halo2_cache = halo2::cached_orchard_v6_verifier().isolated();
        // Both caches must receive real batch successes, then reuse only those successes.
        futures::try_join!(
            sapling_cache.clone().oneshot(sapling_item.clone()),
            halo2_cache.clone().oneshot(orchard_item.clone()),
            halo2_cache.clone().oneshot(ironwood_item.clone()),
        )
        .expect("all v7 bundles verify");
        sapling_cache
            .clone()
            .oneshot(sapling_item.clone())
            .await
            .unwrap();
        halo2_cache
            .clone()
            .oneshot(orchard_item.clone())
            .await
            .unwrap();
        halo2_cache
            .clone()
            .oneshot(ironwood_item.clone())
            .await
            .unwrap();
        assert_eq!(sapling_cache.inner_calls_for(&sapling_item), 1);
        assert_eq!(halo2_cache.inner_calls_for(&orchard_item), 1);
        assert_eq!(halo2_cache.inner_calls_for(&ironwood_item), 1);
        futures::try_join!(
            sapling::verify_single(sapling_item.clone()),
            verify_halo2_single(orchard_item.clone()),
            verify_halo2_single(ironwood_item.clone()),
        )
        .expect("single-item fallbacks agree with the batches");

        let mut swapped_spends = spends.clone();
        swapped_spends.swap(0, 1);
        let mut swapped_actions = orchard_actions.clone();
        swapped_actions.swap(0, 1);

        // Changing either component of an external UTXO changes the signed messages even
        // though its transaction's witnessed ID is unchanged.
        let mut wrong_amount = outputs.clone();
        wrong_amount[1].value = Amount::try_from(120_001).unwrap();
        let wrong_amount_hasher =
            SigHasher::new(&tx, NetworkUpgrade::Nu8, Arc::new(wrong_amount)).unwrap();
        let (wrong_spends, wrong_sapling_binding) =
            wrong_amount_hasher.v7_sapling_sighashes().unwrap();

        let mut wrong_script = outputs.clone();
        wrong_script[1].lock_script = transparent::Script::new(&[0x51]); // OP_TRUE
        let prevouts = Arc::new(outputs);
        let wrong_script_hasher =
            SigHasher::new(&tx, NetworkUpgrade::Nu8, Arc::new(wrong_script)).unwrap();
        let (wrong_actions, wrong_orchard_binding) =
            wrong_script_hasher.v7_orchard_sighashes().unwrap();

        let bad_auth = mutate_binding_signature(
            &tx,
            orchard_bundle.authorization().binding_signature().into(),
        );
        assert_eq!(
            tx.hash(),
            bad_auth.hash(),
            "an auth-only change keeps the txid"
        );
        assert_ne!(wtx_id, witnessed_id(&bad_auth));
        let bad_auth_hasher =
            SigHasher::new(&bad_auth, NetworkUpgrade::Nu8, prevouts.clone()).unwrap();
        assert_eq!(
            bad_auth_hasher.v7_orchard_sighashes().unwrap(),
            (orchard_actions.clone(), orchard_binding)
        );

        let anchor = orchard_bundle.anchor().to_bytes();
        let bad_anchor = replace_wire_field(&tx, anchor, [0; 32]);
        // The anchor is authorizing data too. Its signatures still verify, so the
        // changed witnessed ID must prevent the cached proof from being reused.
        assert_eq!(tx.hash(), bad_anchor.hash());
        assert_ne!(wtx_id, witnessed_id(&bad_anchor));
        let bad_anchor_hasher = SigHasher::new(&bad_anchor, NetworkUpgrade::Nu8, prevouts).unwrap();
        let (bad_anchor_actions, bad_anchor_binding) =
            bad_anchor_hasher.v7_orchard_sighashes().unwrap();
        assert_eq!(bad_anchor_actions, orchard_actions);
        assert_eq!(bad_anchor_binding, orchard_binding);

        let invalid_sapling = [
            sapling::Item::new_v7(
                sapling_bundle.clone(),
                swapped_spends,
                sapling_binding,
                wtx_id,
            ),
            sapling::Item::new_v7(sapling_bundle.clone(), spends, orchard_binding, wtx_id),
            sapling::Item::new_v7(sapling_bundle, wrong_spends, wrong_sapling_binding, wtx_id),
        ];
        for item in invalid_sapling {
            assert_ne!(sapling_item.cache_key(), item.cache_key());
            assert!(sapling_cache.clone().oneshot(item.clone()).await.is_err());
            assert_eq!(sapling_cache.inner_calls_for(&item), 1);
            assert!(sapling::verify_single(item).await.is_err());
        }

        let invalid_orchard = [
            halo2::Item::new_v7(
                orchard_bundle.clone(),
                swapped_actions,
                orchard_binding,
                wtx_id,
            ),
            halo2::Item::new_v7(
                orchard_bundle.clone(),
                orchard_actions.clone(),
                ironwood_binding,
                wtx_id,
            ),
            halo2::Item::new_v7(
                orchard_bundle.clone(),
                ironwood_actions,
                ironwood_binding,
                wtx_id,
            ),
            halo2::Item::new_v7(
                ironwood_bundle,
                orchard_actions.clone(),
                orchard_binding,
                wtx_id,
            ),
            halo2::Item::new_v7(orchard_bundle, wrong_actions, wrong_orchard_binding, wtx_id),
            halo2::Item::new_v7(
                bad_auth_hasher.orchard_bundle().unwrap(),
                orchard_actions,
                orchard_binding,
                witnessed_id(&bad_auth),
            ),
            halo2::Item::new_v7(
                bad_anchor_hasher.orchard_bundle().unwrap(),
                bad_anchor_actions,
                bad_anchor_binding,
                witnessed_id(&bad_anchor),
            ),
        ];
        for item in invalid_orchard {
            assert_ne!(orchard_item.cache_key(), item.cache_key());
            assert_ne!(ironwood_item.cache_key(), item.cache_key());
            assert!(halo2_cache.clone().oneshot(item.clone()).await.is_err());
            assert_eq!(halo2_cache.inner_calls_for(&item), 1);
            assert!(verify_halo2_single(item).await.is_err());
        }
    })
    .await
    .expect("ZIP 248 fixture generation and verification should complete");
}
