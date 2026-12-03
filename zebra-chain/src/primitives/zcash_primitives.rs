//! Contains code that interfaces with the zcash_primitives crate from
//! librustzcash.

use std::{io, sync::Arc};

#[cfg(zcash_unstable = "nu8")]
use zcash_primitives::transaction::sighash::V7SignatureContext;
use zcash_primitives::transaction::{
    self as zp_tx,
    sighash::{PrecomputedSighashData, SignableInput},
    TxVersion,
};
use zcash_protocol::value::{BalanceError, ZatBalance, Zatoshis};
use zcash_script::script;

use crate::{
    amount::{Amount, NonNegative},
    serialization::ZcashSerialize,
    transaction::{HashType, SigHash},
    transparent::{self, Script},
    Error,
};

use crate::{parameters::NetworkUpgrade, transaction::Transaction};

// TODO: move copied and modified code to a separate module.
//
// Used by boilerplate code below.

#[derive(Clone, Debug)]
struct TransparentAuth {
    all_prev_outputs: Arc<Vec<transparent::Output>>,
}

impl zcash_transparent::bundle::Authorization for TransparentAuth {
    type ScriptSig = zcash_transparent::address::Script;
}

// In this block we convert our Output to a librustzcash to TxOut.
// (We could do the serialize/deserialize route but it's simple enough to convert manually)
impl zcash_transparent::sighash::TransparentAuthorizingContext<Zatoshis> for TransparentAuth {
    fn input_amounts(&self) -> Vec<Zatoshis> {
        self.all_prev_outputs
            .iter()
            .map(|prevout| {
                prevout
                    .value
                    .try_into()
                    .expect("will not fail since it was previously validated")
            })
            .collect()
    }

    fn input_scriptpubkeys(&self) -> Vec<zcash_transparent::address::Script> {
        self.all_prev_outputs
            .iter()
            .map(|prevout| {
                zcash_transparent::address::Script(script::Code(
                    prevout.lock_script.as_raw_bytes().into(),
                ))
            })
            .collect()
    }
}

// Boilerplate mostly copied from `zcash/src/rust/src/transaction_ffi.rs` which is required
// to compute sighash.
// TODO: remove/change if they improve the API to not require this.

struct MapTransparent {
    auth: TransparentAuth,
}

impl zcash_transparent::bundle::MapAuth<zcash_transparent::bundle::Authorized, TransparentAuth>
    for MapTransparent
{
    fn map_script_sig(
        &self,
        s: <zcash_transparent::bundle::Authorized as zcash_transparent::bundle::Authorization>::ScriptSig,
    ) -> <TransparentAuth as zcash_transparent::bundle::Authorization>::ScriptSig {
        s
    }

    fn map_authorization(&self, _: zcash_transparent::bundle::Authorized) -> TransparentAuth {
        // TODO: This map should consume self, so we can move self.auth
        self.auth.clone()
    }
}

struct IdentityMap;

impl
    zp_tx::components::sapling::MapAuth<
        sapling_crypto::bundle::Authorized,
        sapling_crypto::bundle::Authorized,
    > for IdentityMap
{
    fn map_spend_proof(
        &mut self,
        p: <sapling_crypto::bundle::Authorized as sapling_crypto::bundle::Authorization>::SpendProof,
    ) -> <sapling_crypto::bundle::Authorized as sapling_crypto::bundle::Authorization>::SpendProof
    {
        p
    }

    fn map_output_proof(
        &mut self,
        p: <sapling_crypto::bundle::Authorized as sapling_crypto::bundle::Authorization>::OutputProof,
    ) -> <sapling_crypto::bundle::Authorized as sapling_crypto::bundle::Authorization>::OutputProof
    {
        p
    }

    fn map_auth_sig(
        &mut self,
        s: <sapling_crypto::bundle::Authorized as sapling_crypto::bundle::Authorization>::AuthSig,
    ) -> <sapling_crypto::bundle::Authorized as sapling_crypto::bundle::Authorization>::AuthSig
    {
        s
    }

    fn map_authorization(
        &mut self,
        a: sapling_crypto::bundle::Authorized,
    ) -> sapling_crypto::bundle::Authorized {
        a
    }
}

impl zp_tx::components::orchard::MapAuth<orchard::bundle::Authorized, orchard::bundle::Authorized>
    for IdentityMap
{
    fn map_spend_auth(
        &self,
        s: <orchard::bundle::Authorized as orchard::bundle::Authorization>::SpendAuth,
    ) -> <orchard::bundle::Authorized as orchard::bundle::Authorization>::SpendAuth {
        s
    }

    fn map_authorization(&self, a: orchard::bundle::Authorized) -> orchard::bundle::Authorized {
        a
    }
}

#[derive(Debug)]
struct PrecomputedAuth {}

impl zp_tx::Authorization for PrecomputedAuth {
    type TransparentAuth = TransparentAuth;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

// End of (mostly) copied code

/// Convert a Zebra transparent::Output into a librustzcash one.
impl TryFrom<&transparent::Output> for zcash_transparent::bundle::TxOut<Zatoshis> {
    type Error = io::Error;

    #[allow(clippy::unwrap_in_result)]
    fn try_from(output: &transparent::Output) -> Result<Self, Self::Error> {
        let serialized_output_bytes = output
            .zcash_serialize_to_vec()
            .expect("zcash_primitives and Zebra transparent output formats must be compatible");

        zp_tx::components::transparent::read_txout(serialized_output_bytes.as_slice())
    }
}

/// Convert a Zebra transparent::Output into a librustzcash one.
impl TryFrom<transparent::Output> for zcash_transparent::bundle::TxOut<Zatoshis> {
    type Error = io::Error;

    // The borrow is actually needed to use TryFrom<&transparent::Output>
    #[allow(clippy::needless_borrow)]
    fn try_from(output: transparent::Output) -> Result<Self, Self::Error> {
        (&output).try_into()
    }
}

/// Convert a Zebra non-negative Amount into a librustzcash one.
impl TryFrom<Amount<NonNegative>> for zcash_protocol::value::Zatoshis {
    type Error = BalanceError;

    fn try_from(amount: Amount<NonNegative>) -> Result<Self, Self::Error> {
        zcash_protocol::value::Zatoshis::from_nonnegative_i64(amount.into())
    }
}

impl TryFrom<Amount> for ZatBalance {
    type Error = BalanceError;

    fn try_from(amount: Amount) -> Result<Self, Self::Error> {
        ZatBalance::from_i64(amount.into())
    }
}

/// Convert a Zebra Script into a librustzcash one.
impl From<&Script> for zcash_transparent::address::Script {
    fn from(script: &Script) -> Self {
        zcash_transparent::address::Script(script::Code(script.as_raw_bytes().to_vec()))
    }
}

/// Convert a Zebra Script into a librustzcash one.
impl From<Script> for zcash_transparent::address::Script {
    // The borrow is actually needed to use From<&Script>
    #[allow(clippy::needless_borrow)]
    fn from(script: Script) -> Self {
        (&script).into()
    }
}

/// Precomputed data used for sighash or txid computation.
#[derive(Debug)]
pub(crate) struct PrecomputedTxData {
    /// The transaction, and the digests that every signature hash of it commits to.
    ///
    /// Computing these once per transaction keeps the cost of computing the signature
    /// hashes of all of its inputs linear in the number of inputs.
    sighash_data: PrecomputedSighashData<PrecomputedAuth>,
    all_previous_outputs: Arc<Vec<transparent::Output>>,
}

impl PrecomputedTxData {
    /// Computes the data used for sighash or txid computation.
    ///
    /// For V4 transactions, uses the network upgrade's consensus branch ID for the sighash,
    /// which must match the branch ID used when the transaction was signed.
    /// Returns an error if `nu` doesn't have a valid consensus branch ID.
    pub(crate) fn new(
        tx: &Transaction,
        nu: NetworkUpgrade,
        all_previous_outputs: Arc<Vec<transparent::Output>>,
    ) -> Result<PrecomputedTxData, Error> {
        let branch_id = nu
            .branch_id()
            .and_then(|cbid| zcash_protocol::consensus::BranchId::try_from(cbid).ok())
            .ok_or(Error::InvalidConsensusBranchId)?;

        // For V5+ transactions, the branch_id is embedded and must match.
        // For V4 transactions, use the network upgrade's branch_id for the sighash.
        let tx_branch_id = tx.inner().consensus_branch_id();
        if tx.version() >= 5 && tx_branch_id != branch_id {
            return Err(Error::InvalidConsensusBranchId);
        }

        Self::from_transaction_with_branch_id(tx, branch_id, all_previous_outputs)
    }

    /// Computes precomputed sighash data with an explicit consensus branch ID.
    ///
    /// Clones the transaction to get an owned `TransactionData` for `map_authorization`,
    /// reconstructing with the correct `branch_id` for V1-V4 sighash computation.
    fn from_transaction_with_branch_id(
        tx: &crate::transaction::Transaction,
        branch_id: zcash_protocol::consensus::BranchId,
        all_previous_outputs: Arc<Vec<transparent::Output>>,
    ) -> Result<PrecomputedTxData, Error> {
        let data = tx.inner().clone().into_data();
        // Older formats do not encode a branch ID and must use the verifier's branch. Never
        // reconstruct a newer format here: v7 includes value-pool deltas and a coinbase bundle,
        // neither of which is represented by the legacy constructor.
        let data = if tx.version() < 5 && data.consensus_branch_id() != branch_id {
            crate::transaction::compat::transaction_data_from_parts(
                data.version(),
                branch_id,
                data.lock_time(),
                data.expiry_height(),
                data.transparent_bundle().cloned(),
                data.sprout_bundle().cloned(),
                data.sapling_bundle().cloned(),
                data.orchard_bundle().cloned(),
                data.ironwood_bundle().cloned(),
            )
        } else {
            data
        };

        #[cfg(zcash_unstable = "nu8")]
        if data.version() == TxVersion::V7 {
            let input_count = data.transparent_bundle().map_or(0, |b| b.vin.len());
            if input_count != all_previous_outputs.len() {
                return Err(Error::Conversion(
                    "incorrect v7 previous-output count".into(),
                ));
            }
            check_v7_index_count(input_count)?;
        }

        let tx_data = data.map_authorization(
            MapTransparent {
                auth: TransparentAuth {
                    all_prev_outputs: all_previous_outputs.clone(),
                },
            },
            IdentityMap,
            IdentityMap,
        );

        // A full validator does not obtain unresolved bundle digests from external providers.
        Ok(PrecomputedTxData {
            sighash_data: PrecomputedSighashData::new(tx_data, &())
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?,
            all_previous_outputs,
        })
    }

    /// Returns the Orchard bundle of the transaction.
    pub fn orchard_bundle(
        &self,
    ) -> Option<orchard::bundle::Bundle<orchard::bundle::Authorized, ZatBalance>> {
        self.sighash_data.tx().orchard_bundle().cloned()
    }

    /// Returns the Ironwood bundle of the transaction (NU6.3 onward).
    ///
    /// The Ironwood bundle reuses the Orchard bundle type; it differs only by pool (separate tree,
    /// nullifier set, and value balance) and is verified under the NU6.3 Action circuit key.
    pub fn ironwood_bundle(
        &self,
    ) -> Option<orchard::bundle::Bundle<orchard::bundle::Authorized, ZatBalance>> {
        self.sighash_data.tx().ironwood_bundle().cloned()
    }

    /// Returns the Sapling bundle of the transaction.
    pub fn sapling_bundle(
        &self,
    ) -> Option<sapling_crypto::Bundle<sapling_crypto::bundle::Authorized, ZatBalance>> {
        self.sighash_data.tx().sapling_bundle().cloned()
    }

    #[cfg(zcash_unstable = "nu8")]
    pub(crate) fn v7_sapling_sighashes(&self) -> Result<(Vec<[u8; 32]>, SigHash), Error> {
        let count = self
            .sighash_data
            .tx()
            .sapling_bundle()
            .map(|bundle| bundle.shielded_spends().len());
        self.v7_bundle_sighashes(
            count,
            |index| V7SignatureContext::SaplingSpend { index },
            V7SignatureContext::SaplingBinding,
        )
    }

    #[cfg(zcash_unstable = "nu8")]
    pub(crate) fn v7_orchard_sighashes(&self) -> Result<(Vec<[u8; 32]>, SigHash), Error> {
        let count = self
            .sighash_data
            .tx()
            .orchard_bundle()
            .map(|b| b.actions().len());
        self.v7_bundle_sighashes(
            count,
            |index| V7SignatureContext::OrchardAction { index },
            V7SignatureContext::OrchardBinding,
        )
    }

    #[cfg(zcash_unstable = "nu8")]
    pub(crate) fn v7_ironwood_sighashes(&self) -> Result<(Vec<[u8; 32]>, SigHash), Error> {
        let count = self
            .sighash_data
            .tx()
            .ironwood_bundle()
            .map(|b| b.actions().len());
        self.v7_bundle_sighashes(
            count,
            |index| V7SignatureContext::IronwoodAction { index },
            V7SignatureContext::IronwoodBinding,
        )
    }

    #[cfg(zcash_unstable = "nu8")]
    fn v7_bundle_sighashes(
        &self,
        count: Option<usize>,
        indexed_context: impl Fn(usize) -> V7SignatureContext<'static>,
        binding_context: V7SignatureContext<'static>,
    ) -> Result<(Vec<[u8; 32]>, SigHash), Error> {
        if self.sighash_data.tx().version() != TxVersion::V7 {
            return Err(Error::Conversion("ZIP 248 sighashes require v7".into()));
        }
        let count = count.ok_or_else(|| Error::Conversion("missing shielded bundle".into()))?;
        check_v7_index_count(count)?;

        let hash = |context| {
            *self
                .sighash_data
                .signature_hash(&SignableInput::V7(context))
                .as_ref()
        };
        let indexed = (0..count)
            .map(|index| hash(indexed_context(index)))
            .collect();
        Ok((indexed, SigHash(hash(binding_context))))
    }
}

/// Checks that every index in a v7 signature vector is encodable as a u16.
#[cfg(zcash_unstable = "nu8")]
fn check_v7_index_count(count: usize) -> Result<(), Error> {
    u16::try_from(count.saturating_sub(1))
        .map(|_| ())
        .map_err(|_| Error::Conversion("v7 signature index exceeds u16".into()))
}

/// A signature context that the SDK cannot hash for the prepared transaction.
#[derive(Debug)]
enum SighashError {
    InvalidHashType,
    PreOverwinter,
    #[cfg(zcash_unstable = "nu8")]
    InvalidV7Context,
    /// Caller passed an `input_index` greater than or equal to the number of
    /// transparent inputs the caller declared in `all_previous_outputs`.
    InputIndexOutOfBounds {
        input_index: usize,
        input_count: usize,
    },
    /// Caller asked for a transparent sighash on a transaction that
    /// `zcash_primitives` parsed without a transparent bundle. This contradicts
    /// the precondition that `Some((input_index, _))` is only passed for
    /// transactions with at least one transparent input.
    NoTransparentBundle,
    /// `input_index` is within bounds for `all_previous_outputs` but out of
    /// bounds for the transparent bundle's `vin` returned by
    /// `zcash_primitives`. Reaching this branch indicates a serialize /
    /// deserialize round-trip inconsistency between Zebra's `Transaction` and
    /// the parsed `zcash_primitives::Transaction`, which would be a bug in
    /// either crate.
    BundleInputCountMismatch {
        input_index: usize,
        bundle_vin_len: usize,
        all_prev_outputs_len: usize,
    },
    /// The previous output's value could not be converted to `Zatoshis`.
    /// Reaching this branch means the caller passed an output whose amount
    /// was not validated by the consensus rules before sighash computation.
    InvalidPreviousOutputAmount,
}

impl std::fmt::Display for SighashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidHashType => f.write_str("invalid signature hash type"),
            Self::PreOverwinter => f.write_str("signature hashing requires Overwinter or later"),
            #[cfg(zcash_unstable = "nu8")]
            Self::InvalidV7Context => f.write_str(
                "v7 requires a pool-specific signature context or an in-range SIGHASH_ALL transparent input",
            ),
            Self::InputIndexOutOfBounds {
                input_index,
                input_count,
            } => write!(
                f,
                "input_index {input_index} is out of bounds (transaction has \
                 {input_count} transparent inputs)"
            ),
            Self::NoTransparentBundle => f.write_str(
                "transparent sighash requested for a transaction with no \
                 transparent bundle (vin and vout both empty)",
            ),
            Self::BundleInputCountMismatch {
                input_index,
                bundle_vin_len,
                all_prev_outputs_len,
            } => write!(
                f,
                "input_index {input_index} valid for all_previous_outputs (len \
                 {all_prev_outputs_len}) but out of bounds for the parsed \
                 transparent bundle (vin len {bundle_vin_len}); this indicates \
                 a serialize/deserialize round-trip inconsistency"
            ),
            Self::InvalidPreviousOutputAmount => f.write_str(
                "previous output amount could not be converted to Zatoshis; \
                 the amount should have been validated before sighash \
                 computation",
            ),
        }
    }
}

impl std::error::Error for SighashError {}

/// Computes a signature hash using the context supplied by a test vector.
#[cfg(test)]
pub(crate) fn sighash(
    precomputed_tx_data: &PrecomputedTxData,
    hash_type: HashType,
    input_index_script_code: Option<(usize, Vec<u8>)>,
) -> SigHash {
    try_sighash(precomputed_tx_data, hash_type, input_index_script_code)
        .expect("sighash tests supply the context from the transaction's test vector")
}

pub(crate) fn try_sighash(
    precomputed_tx_data: &PrecomputedTxData,
    hash_type: HashType,
    input_index_script_code: Option<(usize, Vec<u8>)>,
) -> Result<SigHash, Error> {
    let hash_type = hash_type
        .try_into()
        .map_err(|_| Error::Conversion(SighashError::InvalidHashType.to_string()))?;
    sighash_inner(precomputed_tx_data, hash_type, input_index_script_code)
        .map_err(|err| Error::Conversion(err.to_string()))
}

/// Compute a pre-V5 (V4) signature hash using the raw `hash_type` byte.
///
/// `zcashd` serializes the full raw byte into the V4 sighash preimage and only
/// masks with `SIGHASH_MASK` (0x1f) for selection logic. Callers handling V5+
/// transactions must use [`try_sighash`] instead.
///
/// # Panics
///
/// Panics if the transaction or input index cannot be used for signature hashing.
pub(crate) fn sighash_v4_raw(
    precomputed_tx_data: &PrecomputedTxData,
    raw_hash_type: u8,
    input_index_script_code: Option<(usize, Vec<u8>)>,
) -> SigHash {
    sighash_inner(
        precomputed_tx_data,
        zcash_transparent::sighash::SighashType::from_raw(raw_hash_type),
        input_index_script_code,
    )
    .expect(
        "sighash precondition violated: callers must pass an in-bounds \
         input_index when computing a transparent sighash, and the transaction \
         must contain the transparent input being signed",
    )
}

/// Checks the version and indices before passing the context to the SDK.
fn sighash_inner(
    precomputed_tx_data: &PrecomputedTxData,
    sighash_type: zcash_transparent::sighash::SighashType,
    input_index_script_code: Option<(usize, Vec<u8>)>,
) -> Result<SigHash, SighashError> {
    let version = precomputed_tx_data.sighash_data.tx().version();
    if matches!(version, TxVersion::Sprout(_)) {
        return Err(SighashError::PreOverwinter);
    }

    #[cfg(zcash_unstable = "nu8")]
    if version == TxVersion::V7
        && (sighash_type.encode() != zcash_transparent::sighash::SIGHASH_ALL
            || !input_index_script_code
                .as_ref()
                .is_some_and(|(index, _)| u16::try_from(*index).is_ok()))
    {
        return Err(SighashError::InvalidV7Context);
    }

    let lock_script: zcash_transparent::address::Script;
    let unlock_script: zcash_transparent::address::Script;
    let signable_input = match input_index_script_code {
        Some((input_index, script_code)) => {
            // The spent outputs and bundle inputs both follow transaction input order.
            let all_prev_outputs_len = precomputed_tx_data.all_previous_outputs.len();
            let output = precomputed_tx_data
                .all_previous_outputs
                .get(input_index)
                .ok_or(SighashError::InputIndexOutOfBounds {
                    input_index,
                    input_count: all_prev_outputs_len,
                })?;
            let bundle = precomputed_tx_data
                .sighash_data
                .tx()
                .transparent_bundle()
                .ok_or(SighashError::NoTransparentBundle)?;
            lock_script = output.lock_script.clone().into();
            unlock_script = zcash_transparent::address::Script(script::Code(script_code));
            let value = output
                .value
                .try_into()
                .map_err(|_| SighashError::InvalidPreviousOutputAmount)?;
            let from_parts = zcash_transparent::sighash::SignableInput::from_parts(
                bundle,
                sighash_type,
                input_index,
                &unlock_script,
                &lock_script,
                value,
            )
            .map_err(|_| SighashError::BundleInputCountMismatch {
                input_index,
                bundle_vin_len: bundle.vin.len(),
                all_prev_outputs_len,
            })?;
            SignableInput::transparent(version, from_parts)
        }
        None => SignableInput::Shielded,
    };

    Ok(SigHash(
        *precomputed_tx_data
            .sighash_data
            .signature_hash(&signable_input)
            .as_ref(),
    ))
}

#[cfg(all(test, zcash_unstable = "nu8"))]
mod tests {
    use super::*;
    use crate::transaction::CoinbaseBundle;

    #[test]
    fn v7_precomputation_preserves_coinbase_effects() {
        let coinbase = CoinbaseBundle::from_parts(
            100u32.into(),
            Zatoshis::const_from_u64(10),
            Zatoshis::ZERO,
            vec![0xaa, 0xbb],
            vec![],
            None,
        )
        .unwrap();
        let output = transparent::Output::new(Amount::try_from(10).unwrap(), Script::new(&[0x51]));
        let tx = Transaction::test_v7_coinbase(coinbase, vec![output], Amount::zero());
        let precomputed =
            PrecomputedTxData::new(&tx, NetworkUpgrade::Nu8, Arc::new(vec![])).unwrap();
        let prepared = precomputed.sighash_data.tx();

        assert_eq!(prepared.coinbase_bundle(), tx.coinbase_bundle());
        assert!(prepared
            .value_pool_deltas()
            .iter()
            .eq(tx.value_pool_deltas().iter()));
        assert!(prepared.transparent_bundle().unwrap().vin.is_empty());
    }

    #[test]
    fn v7_index_count_allows_the_last_representable_index() {
        let max_count = usize::from(u16::MAX) + 1;
        assert!(check_v7_index_count(0).is_ok());
        assert!(check_v7_index_count(max_count).is_ok());
        assert!(check_v7_index_count(max_count + 1).is_err());
    }
}
