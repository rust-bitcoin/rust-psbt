// SPDX-License-Identifier: CC0-1.0

use alloc::vec::Vec;
use core::fmt;

use bitcoin::taproot::TapLeafHash;
use bitcoin::{sighash, transaction, PublicKey, XOnlyPublicKey};
use bitcoin_consensus_encoding::VecDecoderError;

/// Error while deserializing a PSBT.
///
/// This error is returned when deserializing a complete PSBT, not for deserializing parts
/// of it or individual data types.
#[derive(Debug)]
#[non_exhaustive]
pub enum DeserializeError {
    /// Invalid magic bytes, expected the ASCII for "psbt" serialized in most significant byte order.
    InvalidMagic([u8; 4]),
    /// The separator for a PSBT must be `0xff`.
    InvalidSeparator(u8),
    /// Error decoding the global map (v0 or v2).
    DecodeGlobal(crate::map::error::GlobalDecodeError),
    /// Error decoding the input maps sequence.
    DecodeInputs(VecDecoderError<crate::map::error::InputDecodeError>),
    /// Error decoding the output maps sequence.
    DecodeOutputs(VecDecoderError<crate::map::error::OutputDecodeError>),
    /// Called `end()` before decoding finished (truncated or incomplete input).
    EarlyEnd(&'static str),
    /// Bytes remained unconsumed after completing decoding.
    Unconsumed,
    /// PSBT has conflicting locking requirements so the locktime cannot be determined.
    LockTime(DetermineLockTimeError),
}

impl fmt::Display for DeserializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(ref magic) => write!(f, "invalid magic bytes: {:?}", magic),
            Self::InvalidSeparator(separator) => {
                write!(f, "invalid separator byte: 0x{:02x}", separator)
            }
            Self::DecodeGlobal(e) => write!(f, "error decoding global map: {}", e),
            Self::DecodeInputs(e) => write!(f, "error decoding input maps: {}", e),
            Self::DecodeOutputs(e) => write!(f, "error decoding output maps: {}", e),
            Self::EarlyEnd(s) => write!(f, "early end of PSBT (still decoding {})", s),
            Self::Unconsumed => write!(f, "unconsumed bytes after PSBT"),
            Self::LockTime(e) => write!(f, "lock time error: {}", e),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DeserializeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::DecodeGlobal(e) => Some(e),
            Self::DecodeInputs(e) => Some(e),
            Self::DecodeOutputs(e) => Some(e),
            Self::InvalidMagic(_)
            | Self::InvalidSeparator(_)
            | Self::EarlyEnd(_)
            | Self::Unconsumed => None,
            Self::LockTime(e) => Some(e),
        }
    }
}

/// Input index out of bounds (actual index, maximum index allowed).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndexOutOfBoundsError {
    /// The index is out of bounds for the `psbt.inputs` vector.
    Inputs {
        /// Attempted index access.
        index: usize,
        /// Length of the PBST inputs vector.
        length: usize,
    },
    /// The index greater than the `psbt.global.input_count`.
    Count {
        /// Attempted index access.
        index: usize,
        /// Global input count.
        count: usize,
    },
}

impl fmt::Display for IndexOutOfBoundsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inputs { ref index, ref length } => write!(
                f,
                "index {} is out-of-bounds for PSBT inputs vector length {}",
                index, length
            ),
            Self::Count { ref index, ref count } =>
                write!(f, "index {} is greater global.input_count {}", index, count),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for IndexOutOfBoundsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inputs { .. } | Self::Count { .. } => None,
        }
    }
}

/// Errors encountered while calculating the sighash message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignError {
    /// Input index out of bounds.
    IndexOutOfBounds(IndexOutOfBoundsError),
    /// Invalid Sighash type.
    InvalidSighashType,
    /// Missing input utxo.
    MissingInputUtxo,
    /// Missing Redeem script.
    MissingRedeemScript,
    /// Missing spending utxo.
    FundingUtxo(FundingUtxoError),
    /// Missing witness script.
    MissingWitnessScript,
    /// Signing algorithm and key type does not match.
    MismatchedAlgoKey,
    /// Attempted to ECDSA sign a non-ECDSA input.
    NotEcdsa,
    /// The `scriptPubkey` is not a P2WPKH script.
    NotWpkh,
    /// Sighash computation error (segwit v0 input).
    SegwitV0Sighash(transaction::InputsIndexError),
    /// Sighash computation error (p2wpkh input).
    P2wpkhSighash(sighash::P2wpkhError),
    /// Sighash computation error (taproot input).
    TaprootError(sighash::TaprootError),
    /// Unable to determine the output type.
    UnknownOutputType,
    /// Unable to find key.
    KeyNotFound,
    /// Attempt to sign an input with the wrong signing algorithm.
    WrongSigningAlgorithm,
    /// The supplied RNG failed to generate Schnorr auxiliary randomness.
    ///
    /// The underlying RNG error is discarded to keep this error type independent
    /// of the `rand` feature.
    RandomnessUnavailable,
    /// Signing request currently unsupported.
    Unsupported,
    /// Witness input will produce a non-witness signature.
    NonWitnessSig,
    /// Non-witness input has a mismatch between the txid and prevout txid.
    NonWitnessUtxoTxidMismatch,
    /// Redeem script hash did not match the hash in the script_pubkey.
    RedeemScriptMismatch,
    /// Native segwit p2wsh script_pubkey did not match witness script hash.
    WitnessScriptMismatchWsh,
    /// Nested segwit p2wsh script_pubkey did not match redeem script hash.
    WitnessScriptMismatchShWsh,
    /// The signature sighash did not match the sighash provided in the input.
    SighashMismatch,
    /// `SIGHASH_SINGLE` used on an input with no output at the same index.
    SighashSingleMissingOutput,
    /// The declared taproot internal key (tweaked with the merkle root) does not produce the
    /// output key committed to by the prevout's `scriptPubKey`.
    TaprootInternalKeyMismatch,
    /// One or more inputs in the signing set produced no signatures. The key
    /// provider doesn't hold keys for them, or they're already fully signed.
    /// Remove these inputs from the signing set.
    NotSigned {
        /// Input indices that produced no signatures.
        indices: Vec<usize>,
    },
    /// The output at index has an empty script pubkey.
    MissingOutputScript {
        /// Index of the offending output.
        index: usize,
    },
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfBounds(ref e) => write_err!(f, "index out of bounds"; e),
            Self::InvalidSighashType => write!(f, "invalid sighash type"),
            Self::MissingInputUtxo => write!(f, "missing input utxo in PSBT"),
            Self::MissingRedeemScript => write!(f, "missing redeem script"),
            Self::FundingUtxo(ref e) => write_err!(f, "input funding utxo error"; e),
            Self::MissingWitnessScript => write!(f, "missing witness script"),
            Self::MismatchedAlgoKey => write!(f, "signing algorithm and key type does not match"),
            Self::NotEcdsa => write!(f, "attempted to ECDSA sign a non-ECDSA input"),
            Self::NotWpkh => write!(f, "the scriptPubkey is not a P2WPKH script"),
            Self::SegwitV0Sighash(ref e) => write_err!(f, "segwit v0 sighash"; e),
            Self::P2wpkhSighash(ref e) => write_err!(f, "p2wpkh sighash"; e),
            Self::TaprootError(ref e) => write_err!(f, "taproot sighash"; e),
            Self::UnknownOutputType => write!(f, "unable to determine the output type"),
            Self::KeyNotFound => write!(f, "unable to find key"),
            Self::WrongSigningAlgorithm =>
                write!(f, "attempt to sign an input with the wrong signing algorithm"),
            Self::RandomnessUnavailable => write!(f, "Schnorr auxiliary randomness unavailable"),
            Self::Unsupported => write!(f, "signing request currently unsupported"),
            Self::NonWitnessSig => write!(f, "witness input will produce a non-witness signature"),
            Self::NonWitnessUtxoTxidMismatch =>
                write!(f, "non-witness input has a mismatch between the txid and prevout txid"),
            Self::RedeemScriptMismatch =>
                write!(f, "redeem script hash did not match the hash in the script_pubkey"),
            Self::WitnessScriptMismatchWsh =>
                write!(f, "native segwit p2wsh script_pubkey did not match witness script hash"),
            Self::WitnessScriptMismatchShWsh =>
                write!(f, "nested segwit p2wsh script_pubkey did not match redeem script hash"),
            Self::SighashMismatch =>
                write!(f, "the signature sighash did not match the sighash provided in the input"),
            Self::SighashSingleMissingOutput =>
                write!(f, "sighash single input has no output at the same index"),
            Self::TaprootInternalKeyMismatch =>
                write!(f, "taproot internal key did not match the output key in the script_pubkey"),
            Self::NotSigned { indices } =>
                write!(f, "no signatures produced for input indices: {indices:?}"),
            Self::MissingOutputScript { index } =>
                write!(f, "output at index {} is missing the script pubkey", index),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SignError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SegwitV0Sighash(ref e) => Some(e),
            Self::P2wpkhSighash(ref e) => Some(e),
            Self::TaprootError(ref e) => Some(e),
            Self::IndexOutOfBounds(ref e) => Some(e),
            Self::FundingUtxo(ref e) => Some(e),
            Self::InvalidSighashType
            | Self::MissingInputUtxo
            | Self::MissingRedeemScript
            | Self::MissingWitnessScript
            | Self::MismatchedAlgoKey
            | Self::NotEcdsa
            | Self::NotWpkh
            | Self::UnknownOutputType
            | Self::KeyNotFound
            | Self::WrongSigningAlgorithm
            | Self::RandomnessUnavailable
            | Self::Unsupported
            | Self::NonWitnessSig
            | Self::NonWitnessUtxoTxidMismatch
            | Self::RedeemScriptMismatch
            | Self::WitnessScriptMismatchWsh
            | Self::WitnessScriptMismatchShWsh
            | Self::SighashMismatch
            | Self::SighashSingleMissingOutput
            | Self::TaprootInternalKeyMismatch
            | Self::NotSigned { .. }
            | Self::MissingOutputScript { .. } => None,
        }
    }
}

/// The input is not 100% unsigned.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotUnsignedError {
    /// Input has already been finalized.
    Finalized,
    /// Input already has signature data.
    SigData,
}

impl fmt::Display for NotUnsignedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Finalized => f.write_str("input has already been finalized"),
            Self::SigData => f.write_str("input already has signature data"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for NotUnsignedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { None }
}

/// Unable to determine lock time, multiple inputs have conflicting locking requirements.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DetermineLockTimeError;

impl fmt::Display for DetermineLockTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "unable to determine lock time, multiple inputs have conflicting locking requirements",
        )
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DetermineLockTimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { None }
}

/// The signature field containing a sighash type that differs from the required type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureSource {
    /// An ECDSA partial signature identified by its public key.
    Ecdsa(PublicKey),
    /// A taproot key-spend signature.
    TapKey,
    /// A taproot script-spend signature identified by its key and leaf hash.
    TapScript(XOnlyPublicKey, TapLeafHash),
    /// A signature already embedded in the input's finalized scriptSig or witness.
    FinalScript,
}

impl fmt::Display for SignatureSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ecdsa(pubkey) => write!(f, "ECDSA signature for {}", pubkey),
            Self::TapKey => write!(f, "taproot key-spend signature"),
            Self::TapScript(key, leaf_hash) =>
                write!(f, "taproot script-spend signature for {} in leaf {}", key, leaf_hash),
            Self::FinalScript => write!(f, "signature in the finalized script"),
        }
    }
}

/// Error checking signatures against an input's required sighash type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignatureSighashTypeError {
    /// The index of the input containing the signature.
    pub input_index: usize,
    /// The signature with the wrong sighash type.
    pub source: SignatureSource,
    /// The sighash type carried by the signature.
    pub got: crate::PsbtSighashType,
    /// The sighash type `PSBT_IN_SIGHASH_TYPE` declares, if set.
    pub declared: Option<crate::PsbtSighashType>,
}

impl fmt::Display for SignatureSighashTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "input {} {} has sighash type {}", self.input_index, self.source, self.got)?;
        match self.declared {
            Some(declared) => write!(f, " rather than declared {}", declared),
            None => f.write_str(" but PSBT_IN_SIGHASH_TYPE does not declare it"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SignatureSighashTypeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { None }
}

/// An error while calculating the fee.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeeError {
    /// Funding utxo error for input.
    FundingUtxo(FundingUtxoError),
    /// Integer overflow in fee calculation adding input.
    InputOverflow,
    /// Integer overflow in fee calculation adding output.
    OutputOverflow,
    /// Negative fee.
    Negative,
}

impl fmt::Display for FeeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FundingUtxo(ref e) => write_err!(f, "funding utxo error for input"; e),
            Self::InputOverflow => f.write_str("integer overflow in fee calculation adding input"),
            Self::OutputOverflow =>
                f.write_str("integer overflow in fee calculation adding output"),
            Self::Negative => f.write_str("PSBT has a negative fee which is not allowed"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for FeeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FundingUtxo(ref e) => Some(e),
            Self::InputOverflow | Self::OutputOverflow | Self::Negative => None,
        }
    }
}

/// An error getting the funding transaction for this input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FundingUtxoError {
    /// The vout is out of bounds for non-witness transaction.
    OutOfBounds {
        /// The vout used as list index.
        vout: usize,
        /// The length of the utxo list.
        len: usize,
    },
    /// No funding utxo found.
    MissingUtxo,
    /// Witness-only UTXO without a non-witness UTXO for independent verification.
    ///
    /// Returned by [`signing_set`](crate::Signer::signing_set) when fee-inflation protection is
    /// active and the non-witness UTXO field required for independent value verification is absent.
    MissingNonWitnessUtxo,
    /// Witness and non witness utxo were provided, but they do not match.
    MismatchingUtxos,
    /// The non witness utxo provided does not match the prevout txid.
    MismatchingTxid,
    /// The final signature does not commit to the claimed witness UTXO amount.
    ///
    /// The amount in [`witness_utxo`](crate::Input::witness_utxo) was checked
    /// against the input's final signature and did not match. This indicates a
    /// forged or tampered witness UTXO.
    AmountMismatch,
    /// The input has no signature that commits to the spending amount.
    ///
    /// The funding amount cannot be authenticated because the input lacks a
    /// verifiable signature. This covers legacy (non-segwit) inputs, whose
    /// sighash does not include the amount, as well as scripts with no
    /// signature checks at all (e.g. `OP_TRUE`).
    ///
    /// Provide a [`non_witness_utxo`](crate::Input::non_witness_utxo) or use
    /// an unchecked extraction method.
    NoVerifiableSignature,
}

impl fmt::Display for FundingUtxoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds { vout, len } => {
                write!(f, "vout {} out of bounds for tx list len: {}", vout, len)
            }
            Self::MissingUtxo => write!(f, "no funding utxo found"),
            Self::MissingNonWitnessUtxo => {
                write!(f, "witness-only UTXO is present but non-witness UTXO is required for independent value verification")
            }
            Self::MismatchingUtxos => {
                write!(f, "witness and non witness data were provided, but they do not match")
            }
            Self::MismatchingTxid => {
                write!(f, "the txid from the non witness utxo doesn't match the prevout txid")
            }
            Self::AmountMismatch => {
                write!(f, "the final signature does not commit to the claimed witness UTXO amount")
            }
            Self::NoVerifiableSignature => {
                write!(
                    f,
                    "the input has no verifiable signature that commits to the spending amount"
                )
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for FundingUtxoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::OutOfBounds { .. }
            | Self::MissingUtxo
            | Self::MissingNonWitnessUtxo
            | Self::MismatchingUtxos
            | Self::MismatchingTxid
            | Self::AmountMismatch
            | Self::NoVerifiableSignature => None,
        }
    }
}

/// Formats error.
///
/// If `std` feature is OFF appends error source (delimited by `: `). We do this because
/// `e.source()` is only available in std builds, without this macro the error source is lost for
/// no-std builds.
macro_rules! write_err {
    ($writer:expr, $string:literal $(, $args:expr)*; $source:expr) => {
        {
            #[cfg(feature = "std")]
            {
                let _ = &$source;   // Prevents clippy warnings.
                write!($writer, $string $(, $args)*)
            }
            #[cfg(not(feature = "std"))]
            {
                write!($writer, concat!($string, ": {}") $(, $args)*, $source)
            }
        }
    }
}
pub(crate) use write_err;
