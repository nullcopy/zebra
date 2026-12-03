//! ZIP 248 coverage through the production transaction crypto dispatcher.

use std::{sync::Arc, time::Duration};

use zebra_chain::{parameters::NetworkUpgrade, transaction::Transaction, transparent};
use zebra_script::CachedFfiTransaction;

use crate::{
    error::TransactionError,
    primitives::{
        cache::{mixed_transaction, mutate_binding_signature},
        halo2, sapling,
    },
    script, BoxError,
};

use super::{super::dispatch_version_verification, HALO2_CACHE_VERIFIER, SAPLING_CACHE_VERIFIER};

async fn verify_with_dispatch(
    tx: Arc<Transaction>,
    previous_outputs: Arc<Vec<transparent::Output>>,
) -> Result<(), BoxError> {
    let nu = NetworkUpgrade::Nu8;
    let prepared = Arc::new(CachedFfiTransaction::new(tx.clone(), previous_outputs, nu)?);
    dispatch_version_verification(&tx, nu, script::Verifier, prepared, tx.unmined_id())?
        .check()
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn v7_dispatch_rejects_each_invalid_bundle_after_warming_caches() {
    tokio::time::timeout(Duration::from_secs(600), async {
        let (tx, previous_outputs) = tokio::task::spawn_blocking(mixed_transaction)
            .await
            .unwrap();
        let tx = Arc::new(tx);
        let previous_outputs = Arc::new(previous_outputs);

        SAPLING_CACHE_VERIFIER
            .scope(
                sapling::VERIFIER.isolated(),
                HALO2_CACHE_VERIFIER.scope(halo2::cached_orchard_v6_verifier().isolated(), async {
                    verify_with_dispatch(tx.clone(), previous_outputs.clone())
                        .await
                        .expect("the mixed v7 transaction must pass and warm the caches");
                    verify_with_dispatch(tx.clone(), previous_outputs.clone())
                        .await
                        .expect("the same valid transaction must pass with warm caches");

                    let sapling = tx.sapling_bundle().unwrap().authorization().binding_sig;
                    let orchard = tx
                        .orchard_bundle()
                        .unwrap()
                        .authorization()
                        .binding_signature();
                    let ironwood = tx
                        .ironwood_bundle()
                        .unwrap()
                        .authorization()
                        .binding_signature();
                    for (pool, signature, expected) in [
                        (
                            "Sapling",
                            sapling.into(),
                            TransactionError::SaplingVerificationFailed,
                        ),
                        (
                            "Orchard",
                            orchard.into(),
                            TransactionError::Halo2VerificationFailed,
                        ),
                        (
                            "Ironwood",
                            ironwood.into(),
                            TransactionError::Halo2VerificationFailed,
                        ),
                    ] {
                        let mutated = Arc::new(mutate_binding_signature(&tx, signature));
                        assert_eq!(mutated.hash(), tx.hash(), "{pool}: txid is effects-only");
                        assert_ne!(
                            mutated.unmined_id(),
                            tx.unmined_id(),
                            "{pool}: witnessed ID"
                        );
                        let error = verify_with_dispatch(mutated, previous_outputs.clone())
                            .await
                            .expect_err("the dispatcher must check every shielded bundle");
                        assert_eq!(
                            error.downcast_ref::<TransactionError>(),
                            Some(&expected),
                            "{pool}: unexpected authorization failure: {error}",
                        );
                    }
                }),
            )
            .await;
    })
    .await
    .expect("ZIP 248 fixture generation and dispatch should complete");
}
