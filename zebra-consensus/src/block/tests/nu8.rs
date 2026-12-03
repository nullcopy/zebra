//! ZIP 248 transaction and block accounting vectors.

use std::collections::HashMap;

use zebra_chain::{
    amount::NonNegative,
    block::tests::generate::{block_header, transparent_v7_coinbase},
    parameters::{
        subsidy::{nsm_fee_contribution, CoinbaseTransactionError},
        testnet::{ConfiguredActivationHeights, RegtestParameters},
    },
    transparent,
    value_balance::{ValueBalance, ValueBalanceError},
};

use super::*;
use crate::{
    error::TransactionError,
    transaction::{check_block_context_rules, BlockContext},
};

fn network() -> Network {
    Network::new_regtest(RegtestParameters {
        activation_heights: ConfiguredActivationHeights {
            nu7: Some(1),
            nu8: Some(2),
            ..Default::default()
        },
        nsm_reissuance_height: Some(Height(100)),
        ..Default::default()
    })
}

fn amount(zats: i64) -> Amount<NonNegative> {
    Amount::try_from(zats).unwrap()
}

fn output(zats: i64) -> transparent::Output {
    transparent::Output::new(amount(zats), transparent::Script::new(&[0x51])) // OP_TRUE
}

#[test]
fn v7_mixed_block_gross_fees_and_negative_coinbase_delta() {
    let network = network();
    let height = Height(3);
    let funding = Transaction::test_v5(
        NetworkUpgrade::Nu7,
        vec![transparent::Input::Coinbase {
            height: Height(1),
            data: vec![1],
            sequence: u32::MAX,
        }],
        vec![output(100); 3],
        LockTime::unlocked(),
        Height(1),
    );
    let funding_hash = funding.hash();
    let utxos: HashMap<_, _> = funding
        .outputs()
        .into_iter()
        .enumerate()
        .map(|(index, output)| {
            (
                transparent::OutPoint {
                    hash: funding_hash,
                    index: u32::try_from(index).unwrap(),
                },
                transparent::Utxo::new(output, Height(1), true),
            )
        })
        .collect();
    let input = |index| transparent::Input::PrevOut {
        outpoint: transparent::OutPoint {
            hash: funding_hash,
            index,
        },
        unlock_script: transparent::Script::new(&[]),
        sequence: u32::MAX,
    };

    // Each spend pays 1 zatoshi. The ZIP 235 block contribution is 1 zatoshi,
    // whereas rounding each fee separately would contribute none.
    let v5 = Transaction::test_v5(
        NetworkUpgrade::Nu8,
        vec![input(0)],
        vec![output(99)],
        LockTime::unlocked(),
        height,
    );
    let v6 = Transaction::test_v6(
        NetworkUpgrade::Nu8,
        vec![input(1)],
        vec![output(99)],
        LockTime::unlocked(),
        height,
    );
    let spend_v7 = |fee| {
        Transaction::test_v7(
            vec![input(2)],
            vec![output(99)],
            LockTime::unlocked(),
            height,
            amount(fee),
        )
    };
    let v7 = spend_v7(1);
    let false_delta = spend_v7(2);
    assert_eq!(
        false_delta
            .value_balance(&utxos)
            .unwrap()
            .transaction_fee(&false_delta),
        Err(ValueBalanceError::TransparentDeltaMismatch {
            encoded: 2,
            actual: 1,
        })
    );

    let coinbase = transparent_v7_coinbase(height, 0, 0, 3);
    assert_eq!(coinbase.outputs()[0].value(), amount(2));
    assert_eq!(
        coinbase.value_pool_deltas().coinbase_value().map(i64::from),
        Some(-1)
    );

    let block = Block {
        header: Arc::new(block_header().0),
        transactions: [coinbase.clone(), v5, v6, v7]
            .into_iter()
            .map(Arc::new)
            .collect(),
    };
    let (change, fees) = block
        .chain_value_pool_change_and_fees(
            &utxos,
            DeferredPoolBalanceChange::zero(),
            &network,
            ValueBalance::from_transparent_amount(amount(300)),
        )
        .unwrap();
    assert_eq!(fees, Some(amount(3)));
    assert_eq!(block.transaction_fees(&utxos).unwrap(), amount(3));
    assert_eq!(nsm_fee_contribution(height, &network, amount(3)), amount(1));
    assert_eq!(change.transparent_amount().zatoshis(), -1);
    assert_eq!(change.nsm_amount().zatoshis(), 1);

    let check_payout = |tx: &Transaction| {
        zebra_chain::parameters::subsidy::miner_fees_are_valid(
            tx,
            height,
            fees.unwrap(),
            amount(0),
            DeferredPoolBalanceChange::zero(),
            &network,
        )
    };
    assert_eq!(check_payout(&coinbase), Ok(()));
    // This coinbase is locally balanced, but encodes only two of the three fees.
    assert_eq!(
        check_payout(&transparent_v7_coinbase(height, 0, 0, 2)),
        Err(CoinbaseTransactionError::CoinbaseFeeMismatch {
            encoded: 2,
            expected: 3,
        })
    );

    let mut wrong_spend = block;
    wrong_spend.transactions[3] = Arc::new(false_delta);
    assert!(matches!(
        wrong_spend.transaction_fees(&utxos),
        Err(ValueBalanceError::TransparentDeltaMismatch { .. })
    ));
}

#[test]
fn v7_coinbase_placement_and_block_context() {
    let network = network();
    let height = Height(2);
    let coinbase = Arc::new(transparent_v7_coinbase(height, 1, 0, 0));
    let other_coinbase = Arc::new(transparent_v7_coinbase(height, 2, 0, 0));
    let header = Arc::new(block_header().0);
    let block = Block {
        transactions: vec![coinbase.clone()],
        header: header.clone(),
    };
    assert!(check::coinbase_is_first(&block).is_ok());

    let block = Block {
        transactions: vec![coinbase.clone(), other_coinbase],
        header: header.clone(),
    };
    assert!(matches!(
        check::coinbase_is_first(&block),
        Err(BlockError::Transaction(
            TransactionError::CoinbaseAfterFirst
        ))
    ));

    let context = |height| BlockContext {
        height,
        time: header.time,
        network_upgrade: NetworkUpgrade::current(&network, height),
    };
    assert_eq!(
        check_block_context_rules(&coinbase, &context(height), &network),
        Ok(())
    );
    assert_eq!(
        check_block_context_rules(&coinbase, &context(Height(1)), &network),
        Err(TransactionError::UnsupportedByNetworkUpgrade(
            7,
            NetworkUpgrade::Nu7
        ))
    );
    assert_eq!(
        check_block_context_rules(&coinbase, &context(Height(3)), &network),
        Err(TransactionError::CoinbaseBlockHeight {
            encoded: 2,
            block_height: Height(3),
        })
    );

    let mut wrong_expiry = coinbase.as_ref().clone();
    wrong_expiry.set_expiry_height(Height(3));
    assert!(matches!(
        check_block_context_rules(&wrong_expiry, &context(height), &network),
        Err(TransactionError::InvalidV7Transaction(
            zcash_primitives::transaction::V7ConsensusError::CoinbaseExpiryHeightMismatch { .. }
        ))
    ));
}
