//! Error types for `ParametersBuilder`.

use std::path::PathBuf;

use thiserror::Error;

/// An error that can occur when building `Parameters` using `ParametersBuilder`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParametersBuilderError {
    #[error("cannot use reserved network name '{network_name}' as configured Testnet name, reserved names: {reserved_names:?}")]
    #[non_exhaustive]
    ReservedNetworkName {
        network_name: String,
        reserved_names: Vec<&'static str>,
    },

    #[error("network name {network_name} is too long, must be {max_length} characters or less")]
    #[non_exhaustive]
    NetworkNameTooLong {
        network_name: String,
        max_length: usize,
    },

    #[error("network name must include only alphanumeric characters or '_'")]
    #[non_exhaustive]
    InvalidCharacter,

    #[error("network magic should be distinct from reserved network magics")]
    #[non_exhaustive]
    ReservedNetworkMagic,

    #[error("configured genesis hash must parse")]
    #[non_exhaustive]
    InvalidGenesisHash,

    #[error(
        "activation heights on ParametersBuilder must not be set after setting funding streams"
    )]
    #[non_exhaustive]
    LockFundingStreams,

    #[error("activation height must be valid")]
    #[non_exhaustive]
    InvalidActivationHeight,

    #[error("Height(0) is reserved for the `Genesis` upgrade")]
    #[non_exhaustive]
    InvalidHeightZero,

    #[error("halving interval must be in 1..=Height::MAX and produce supported halving indices and heights; configured funding streams require a nonzero address period, and reissuance requires a positive NSM coefficient")]
    #[non_exhaustive]
    InvalidHalvingInterval,

    #[error("scheduled issuance through the maximum supported height, excluding unspendable genesis issuance, must not exceed MAX_MONEY; early spacing upgrades may require slow_start_interval = 0")]
    #[non_exhaustive]
    InvalidSubsidySchedule,

    #[error("network upgrades must be activated in order specified by the protocol")]
    #[non_exhaustive]
    OutOfOrderUpgrades,

    /// A configured network upgrade has no consensus branch ID in this build.
    #[error("network upgrade {upgrade} has no consensus branch ID in this build, so it can't be given an activation height")]
    #[non_exhaustive]
    MissingBranchId {
        /// The configured upgrade with no consensus branch ID.
        upgrade: crate::parameters::NetworkUpgrade,
    },

    #[error("difficulty limits are valid expanded values")]
    #[non_exhaustive]
    InvaildDifficultyLimits,

    #[error("halving interval on ParametersBuilder must not be set after setting funding streams")]
    #[non_exhaustive]
    HalvingIntervalAfterFundingStreams,

    /// A funding stream recipient does not cover the configured address periods.
    #[error("funding stream recipient {receiver:?} requires {required} addresses, but only {provided} were provided")]
    #[non_exhaustive]
    InsufficientFundingStreamAddresses {
        /// The recipient whose address list is too short.
        receiver: super::subsidy::FundingStreamReceiver,
        /// The minimum number of addresses needed for the configured height range.
        required: usize,
        /// The number of configured addresses.
        provided: usize,
    },

    /// Two nonempty funding stream height ranges overlap after applying inherited defaults.
    #[error("funding stream height ranges {first:?} and {second:?} overlap")]
    #[non_exhaustive]
    OverlappingFundingStreamRanges {
        /// The earlier configured range in the overlapping pair.
        first: std::ops::Range<crate::block::Height>,
        /// The later configured range in the overlapping pair.
        second: std::ops::Range<crate::block::Height>,
    },

    /// A non-deferred funding stream recipient uses an address without a supported payment script.
    #[error("funding stream recipient {receiver:?} uses unsupported address {address}; only P2SH and P2PKH addresses are supported")]
    #[non_exhaustive]
    UnsupportedFundingStreamAddress {
        /// The receiver whose payment cannot be represented by a supported funding stream script.
        receiver: super::subsidy::FundingStreamReceiver,
        /// The unsupported address.
        address: crate::transparent::Address,
    },

    #[error("checkpoints file format must be valid")]
    #[non_exhaustive]
    InvalidCheckpointsFormat,

    #[error("must parse checkpoints")]
    #[non_exhaustive]
    FailedToParseDefaultCheckpoint,

    #[error("could not read file at configured checkpoints file path: {path_buf:?}")]
    #[non_exhaustive]
    FailedToReadCheckpointFile { path_buf: PathBuf },

    #[error("could not parse checkpoints at the provided path: {path_buf:?}, err: {err}")]
    #[non_exhaustive]
    FailedToParseCheckpointFile { path_buf: PathBuf, err: String },

    #[error("configured checkpoints must be valid")]
    #[non_exhaustive]
    InvalidCustomCheckpoints,

    #[error("first checkpoint hash must match genesis hash")]
    #[non_exhaustive]
    CheckpointGenesisMismatch,

    #[error(
        "checkpoints must be provided for block heights below the mandatory checkpoint height"
    )]
    #[non_exhaustive]
    InsufficientCheckpointCoverage,

    /// NU8 blocks must be semantically verified, so a post-activation checkpoint
    /// cannot cover the historical blocks requiring checkpoint verification.
    #[cfg(zcash_unstable = "nu8")]
    #[error("NU8 networks require a checkpoint at or above the mandatory height and before NU8")]
    #[non_exhaustive]
    NoMandatoryCheckpointBeforeNu8,

    /// An NU8 network uses a public Testnet checkpoint beyond genesis.
    #[cfg(zcash_unstable = "nu8")]
    #[error("configured NU8 networks cannot use public Testnet checkpoints beyond genesis; configure checkpoints for this chain")]
    #[non_exhaustive]
    PublicTestnetCheckpointsAtNu8,

    /// The v7 coinbase format cannot represent a nonzero one-time lockbox disbursement.
    #[cfg(zcash_unstable = "nu8")]
    #[error("v7 mining cannot encode a nonzero one-time lockbox disbursement at or after NU8; activate NU6.1 before NU8, clear lockbox_disbursements, or configure only zero amounts")]
    #[non_exhaustive]
    LockboxDisbursementAtNu8,

    #[error("the NSM reissuance height must be at or after the NU7 activation height")]
    #[non_exhaustive]
    NsmReissuanceHeightBeforeNu7,
}
