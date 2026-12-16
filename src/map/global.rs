// SPDX-License-Identifier: CC0-1.0

use alloc::collections::{btree_map, BTreeMap};
use core::convert::TryFrom;
use core::fmt;

use bitcoin::bip32::{DerivationPath, Fingerprint, KeySource, Xpub};
use bitcoin::locktime::absolute;
use bitcoin::transaction;
#[cfg(feature = "silent-payments")]
use bitcoin::CompressedPublicKey;
use bitcoin_consensus_encoding::{
    ByteVecDecoder, CompactSizeEncoder, Decoder, DecoderStatus, Encoder, EncoderStatus, IterEncoder,
};

use super::count::{Count, CountEncoder};
use super::framing::{KeyValueEncoder, KeyValueIter, ValueDecoder, ValueDecoderError};
use super::{
    Key, KeyDecoder, Proprietary, ProprietaryKey, ProprietaryKeyValueIter, SeparatorEncoder,
    Unknown, UnknownKey, UnknownKeyValueIter,
};
use crate::consts::{
    PSBT_GLOBAL_FALLBACK_LOCKTIME, PSBT_GLOBAL_INPUT_COUNT, PSBT_GLOBAL_OUTPUT_COUNT,
    PSBT_GLOBAL_PROPRIETARY, PSBT_GLOBAL_TX_MODIFIABLE, PSBT_GLOBAL_TX_VERSION,
    PSBT_GLOBAL_UNSIGNED_TX, PSBT_GLOBAL_VERSION, PSBT_GLOBAL_XPUB, PSBT_SEPARATOR,
};
#[cfg(feature = "silent-payments")]
use crate::consts::{PSBT_GLOBAL_SP_DLEQ, PSBT_GLOBAL_SP_ECDH_SHARE};
use crate::encoding::codecs::key_source::KeySourceDecoder;
use crate::encoding::PsbtEncode;
use crate::map::error::{
    GlobalDecodeError, InvalidUnknownKeyError, KeyDecodeError, XpubDecodeError,
};
#[cfg(feature = "silent-payments")]
use crate::silent_payments::DleqProof;
use crate::tx_modifiable_flags::{TxModifiableFlags, TxModifiableFlagsEncoder};
use crate::version::{Version, VersionDecoderError, VersionEncoder};
use crate::V2;

/// Recognized PSBT global key types (v2, BIP-370).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub(crate) enum GlobalKeyType {
    UnsignedTx = PSBT_GLOBAL_UNSIGNED_TX,
    Xpub = PSBT_GLOBAL_XPUB,
    TxVersion = PSBT_GLOBAL_TX_VERSION,
    FallbackLocktime = PSBT_GLOBAL_FALLBACK_LOCKTIME,
    InputCount = PSBT_GLOBAL_INPUT_COUNT,
    OutputCount = PSBT_GLOBAL_OUTPUT_COUNT,
    TxModifiable = PSBT_GLOBAL_TX_MODIFIABLE,
    #[cfg(feature = "silent-payments")]
    SpEcdhShare = PSBT_GLOBAL_SP_ECDH_SHARE,
    #[cfg(feature = "silent-payments")]
    SpDleq = PSBT_GLOBAL_SP_DLEQ,
    Version = PSBT_GLOBAL_VERSION,
    Proprietary = PSBT_GLOBAL_PROPRIETARY,
}

impl GlobalKeyType {
    pub(crate) fn from_u64(v: u64) -> Option<Self> {
        match v {
            PSBT_GLOBAL_UNSIGNED_TX => Some(Self::UnsignedTx),
            PSBT_GLOBAL_XPUB => Some(Self::Xpub),
            PSBT_GLOBAL_TX_VERSION => Some(Self::TxVersion),
            PSBT_GLOBAL_FALLBACK_LOCKTIME => Some(Self::FallbackLocktime),
            PSBT_GLOBAL_INPUT_COUNT => Some(Self::InputCount),
            PSBT_GLOBAL_OUTPUT_COUNT => Some(Self::OutputCount),
            PSBT_GLOBAL_TX_MODIFIABLE => Some(Self::TxModifiable),
            #[cfg(feature = "silent-payments")]
            PSBT_GLOBAL_SP_ECDH_SHARE => Some(Self::SpEcdhShare),
            #[cfg(feature = "silent-payments")]
            PSBT_GLOBAL_SP_DLEQ => Some(Self::SpDleq),
            PSBT_GLOBAL_VERSION => Some(Self::Version),
            PSBT_GLOBAL_PROPRIETARY => Some(Self::Proprietary),
            _ => None,
        }
    }
}

/// A key in a global map whose type value is not recognized.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "Key"))]
pub struct GlobalUnknownKey(Key);

impl TryFrom<Key> for GlobalUnknownKey {
    type Error = InvalidUnknownKeyError;
    fn try_from(key: Key) -> Result<Self, Self::Error> {
        if GlobalKeyType::from_u64(key.type_value).is_some() {
            return Err(InvalidUnknownKeyError(key.type_value));
        }
        Ok(Self(key))
    }
}

impl GlobalUnknownKey {
    /// Constructs a new unknown key, validating that `key.type_value` is
    /// not a recognized PSBT type for this map and version.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidUnknownKeyError`] if `key.type_value` is recognized.
    pub fn new(key: Key) -> Result<Self, InvalidUnknownKeyError> { Self::try_from(key) }

    /// Returns a reference to the underlying [`Key`].
    pub fn as_key(&self) -> &Key { &self.0 }

    /// Consumes `self`, returning the underlying [`Key`].
    pub fn into_key(self) -> Key { self.0 }
}

impl UnknownKey for GlobalUnknownKey {
    fn type_value(&self) -> u64 { self.0.type_value }
    fn key_data(&self) -> &[u8] { &self.0.key }
}

/// The global key-value map.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Global {
    /// The version number of this PSBT.
    pub version: Version,
    /// The version number of the transaction being built.
    ///
    /// BIP-370 requires the `PSBT_GLOBAL_TX_VERSION` key in PSBTv2; a PSBTv2
    /// missing it is invalid. A freshly created [`Global`] starts with
    /// [`transaction::Version::TWO`], the standard version since BIP-68, but
    /// may be overridden via [`Creator::transaction_version`].
    ///
    /// [`Creator::transaction_version`]: crate::Creator::transaction_version
    pub tx_version: transaction::Version,
    /// The transaction locktime to use if no inputs specify a required locktime.
    fallback_lock_time: Option<absolute::LockTime>,
    /// A bitfield for various transaction modification flags.
    pub tx_modifiable_flags: TxModifiableFlags,
    /// The number of inputs in this PSBT.
    pub input_count: Count,
    /// The number of outputs in this PSBT.
    pub output_count: Count,
    /// A map from xpub to the used key fingerprint and derivation path as defined by BIP 32.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub xpubs: BTreeMap<Xpub, KeySource>,
    /// BIP-375: Map from scan public key to ECDH share.
    #[cfg(feature = "silent-payments")]
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub sp_ecdh_shares: BTreeMap<CompressedPublicKey, CompressedPublicKey>,
    /// BIP-375: Map from scan public key to DLEQ proof.
    #[cfg(feature = "silent-payments")]
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub sp_dleq_proofs: BTreeMap<CompressedPublicKey, DleqProof>,
    /// Global proprietary key-value pairs.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub proprietaries: BTreeMap<ProprietaryKey, Proprietary>,
    /// Unknown global key-value pairs.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub unknowns: BTreeMap<GlobalUnknownKey, Unknown>,
}

impl Global {
    fn new() -> Self {
        Self {
            version: V2,
            tx_version: transaction::Version::TWO,
            fallback_lock_time: None,
            tx_modifiable_flags: TxModifiableFlags::new(),
            input_count: Count::from(0),
            output_count: Count::from(0),
            xpubs: Default::default(),
            #[cfg(feature = "silent-payments")]
            sp_ecdh_shares: Default::default(),
            #[cfg(feature = "silent-payments")]
            sp_dleq_proofs: Default::default(),
            proprietaries: Default::default(),
            unknowns: Default::default(),
        }
    }

    /// Returns the fallback lock time, if set.
    ///
    /// This is the `PSBT_GLOBAL_FALLBACK_LOCKTIME` field, the transaction
    /// locktime to use when no inputs specify a required locktime. When absent,
    /// BIP-370 specifies it is assumed to be `0`.
    pub fn fallback_lock_time(&self) -> Option<absolute::LockTime> { self.fallback_lock_time }

    /// Consumes `self` and returns a new [`Global`] with the fallback lock time set.
    /// Only the [`Creator`](crate::Creator) role should call this during construction.
    pub(crate) fn with_fallback_lock_time(mut self, lock: absolute::LockTime) -> Self {
        self.fallback_lock_time = Some(lock);
        self
    }

    /// Combines [`Global`] with `other`.
    ///
    /// Fields absent from `self` are filled in from `other`. When both sides carry a value the one
    /// in `self` is kept, so the function is not commutative on conflicting values. The transaction
    /// modifiable flags are the exception; they are merged, see [`TxModifiableFlags::combine`].
    pub fn combine(&mut self, other: Self) -> Result<(), CombineError> {
        // Combining different versions of PSBT without explicit conversion is out of scope.
        if self.version != other.version {
            return Err(CombineError::VersionMismatch { this: self.version, that: other.version });
        }

        // No real reason to support this either.
        if self.tx_version != other.tx_version {
            return Err(CombineError::TxVersionMismatch {
                this: self.tx_version,
                that: other.tx_version,
            });
        }

        v2_combine_map!(xpubs, self, other);
        v2_combine_option!(fallback_lock_time, self, other);
        self.tx_modifiable_flags.combine(other.tx_modifiable_flags);

        #[cfg(feature = "silent-payments")]
        v2_combine_map!(sp_ecdh_shares, self, other);
        #[cfg(feature = "silent-payments")]
        v2_combine_map!(sp_dleq_proofs, self, other);
        v2_combine_map!(proprietaries, self, other);
        v2_combine_map!(unknowns, self, other);

        Ok(())
    }
}

impl Default for Global {
    fn default() -> Self { Self::new() }
}

/// The internal state of the global map push decoder.
#[derive(Debug, Default)]
enum DecoderStage {
    /// Checking the next byte for the map separator.
    #[default]
    DecodingSeparator,
    /// Reading the next key from the stream. The caller has already confirmed the
    /// stream does not start with a separator, so this decoder only sees real key data.
    DecodingKey(KeyDecoder),
    /// Decoding a version value.
    DecodingVersion { key: Key, decoder: VersionValueDecoder },
    /// Decoding a transaction version value.
    DecodingTxVersion { key: Key, decoder: TxVersionValueDecoder },
    /// Decoding a lock time value.
    DecodingLockTime { key: Key, decoder: FallbackLockTimeValueDecoder },
    /// Decoding an input count value.
    DecodingInputCount { key: Key, decoder: CountValueDecoder },
    /// Decoding an output count value.
    DecodingOutputCount { key: Key, decoder: CountValueDecoder },
    /// Decoding a single-byte modifiable-flags value.
    DecodingTxModifiable { key: Key, decoder: FlagsValueDecoder },
    /// Decoding an xpub value (fingerprint + path).
    DecodingXpub { key: Key, decoder: KeySourceDecoder },
    /// Decoding a proprietary value.
    DecodingProprietary { key: Key, decoder: ByteVecDecoder },
    /// Decoding an unknown value.
    DecodingUnknown { key: GlobalUnknownKey, decoder: ByteVecDecoder },
    #[cfg(feature = "silent-payments")]
    /// Decoding an ECDH share for silent payments.
    DecodingSpEcdhShare { key: Key, decoder: ValueDecoder<CompressedPublicKey> },
    #[cfg(feature = "silent-payments")]
    /// Decoding a DLEQ proof for silent payments.
    DecodingSpDleqProof { key: Key, decoder: ValueDecoder<DleqProof> },
    /// The end-of-map separator has been reached.
    Done(Global),
    /// The decoder has entered a non-recoverable error state.
    Errored,
}

impl DecoderStage {
    /// Select the appropriate value-decoding stage based on the decoded key.
    fn from_key(key: Key) -> Result<Self, GlobalDecodeError> {
        match GlobalKeyType::from_u64(key.type_value) {
            Some(GlobalKeyType::Version) => {
                if !key.key.is_empty() {
                    return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingVersion { key, decoder: VersionValueDecoder::default() })
            }
            Some(GlobalKeyType::TxVersion) => {
                if !key.key.is_empty() {
                    return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingTxVersion { key, decoder: TxVersionValueDecoder::default() })
            }
            Some(GlobalKeyType::FallbackLocktime) => {
                if !key.key.is_empty() {
                    return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingLockTime { key, decoder: FallbackLockTimeValueDecoder::default() })
            }
            Some(GlobalKeyType::InputCount) => {
                if !key.key.is_empty() {
                    return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingInputCount { key, decoder: CountValueDecoder::default() })
            }
            Some(GlobalKeyType::OutputCount) => {
                if !key.key.is_empty() {
                    return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingOutputCount { key, decoder: CountValueDecoder::default() })
            }
            Some(GlobalKeyType::TxModifiable) => {
                if !key.key.is_empty() {
                    return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingTxModifiable { key, decoder: FlagsValueDecoder::default() })
            }
            Some(GlobalKeyType::Xpub) =>
                Ok(Self::DecodingXpub { key, decoder: KeySourceDecoder::default() }),
            Some(GlobalKeyType::Proprietary) =>
                Ok(Self::DecodingProprietary { key, decoder: ByteVecDecoder::new() }),
            #[cfg(feature = "silent-payments")]
            Some(GlobalKeyType::SpEcdhShare) =>
                Ok(Self::DecodingSpEcdhShare { key, decoder: ValueDecoder::default() }),
            #[cfg(feature = "silent-payments")]
            Some(GlobalKeyType::SpDleq) =>
                Ok(Self::DecodingSpDleqProof { key, decoder: ValueDecoder::default() }),
            Some(GlobalKeyType::UnsignedTx) =>
                Err(GlobalDecodeError::KeyDecode(KeyDecodeError::ExcludedKey {
                    key_type_value: key.type_value,
                })),
            None => {
                let key =
                    GlobalUnknownKey::new(key).map_err(GlobalDecodeError::InvalidUnknownKey)?;
                Ok(Self::DecodingUnknown { key, decoder: ByteVecDecoder::new() })
            }
        }
    }
}

/// Decoder for a PSBT global map.
///
/// Uses a push-based state machine. After each key is decoded, a type-specific composite
/// decoder (handling both the compact-size length prefix and the value) is selected based
/// on the key type.
#[derive(Debug, Default)]
pub struct GlobalDecoder {
    stage: DecoderStage,
    /// Required fields.
    version: Option<Version>,
    tx_version: Option<transaction::Version>,
    input_count: Option<Count>,
    output_count: Option<Count>,
    /// Optional / accumulating fields.
    fallback_lock_time: Option<absolute::LockTime>,
    tx_modifiable_flags: Option<TxModifiableFlags>,
    xpubs: BTreeMap<Xpub, (Fingerprint, DerivationPath)>,
    #[cfg(feature = "silent-payments")]
    sp_ecdh_shares: BTreeMap<CompressedPublicKey, CompressedPublicKey>,
    #[cfg(feature = "silent-payments")]
    sp_dleq_proofs: BTreeMap<CompressedPublicKey, DleqProof>,
    proprietaries: BTreeMap<ProprietaryKey, Proprietary>,
    unknowns: BTreeMap<GlobalUnknownKey, Unknown>,
}

impl Decoder for GlobalDecoder {
    type Output = Global;
    type Error = GlobalDecodeError;

    #[allow(clippy::too_many_lines)] // State machine, necessary complexity.
    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<DecoderStatus, Self::Error> {
        if matches!(&self.stage, DecoderStage::Done(_)) {
            return Ok(DecoderStatus::Ready);
        }

        loop {
            // DecodingSeparator: check for separator or transition to key decode.
            if matches!(&self.stage, DecoderStage::DecodingSeparator) {
                match bytes.split_first() {
                    Some((&PSBT_SEPARATOR, rest)) => {
                        *bytes = rest;
                        let version =
                            self.version.take().ok_or(GlobalDecodeError::MissingVersion)?;
                        let tx_version =
                            self.tx_version.take().ok_or(GlobalDecodeError::MissingTxVersion)?;
                        let tx_modifiable_flags =
                            self.tx_modifiable_flags.take().unwrap_or_default();

                        let input_count =
                            self.input_count.take().ok_or(GlobalDecodeError::MissingInputCount)?;

                        let output_count = self
                            .output_count
                            .take()
                            .ok_or(GlobalDecodeError::MissingOutputCount)?;

                        #[cfg(feature = "silent-payments")]
                        {
                            if !self.sp_ecdh_shares.keys().eq(self.sp_dleq_proofs.keys()) {
                                return Err(GlobalDecodeError::SpFieldMismatch);
                            }
                        }

                        self.stage = DecoderStage::Done(Global {
                            tx_version,
                            fallback_lock_time: self.fallback_lock_time.take(),
                            input_count,
                            output_count,
                            tx_modifiable_flags,
                            version,
                            #[cfg(feature = "silent-payments")]
                            sp_ecdh_shares: core::mem::take(&mut self.sp_ecdh_shares),
                            #[cfg(feature = "silent-payments")]
                            sp_dleq_proofs: core::mem::take(&mut self.sp_dleq_proofs),
                            xpubs: core::mem::take(&mut self.xpubs),
                            proprietaries: core::mem::take(&mut self.proprietaries),
                            unknowns: core::mem::take(&mut self.unknowns),
                        });
                        return Ok(DecoderStatus::Ready);
                    }
                    Some((_, _)) => {
                        // Not a separator, fall through to push these bytes into a fresh decoder.
                        self.stage = DecoderStage::DecodingKey(KeyDecoder::default());
                    }
                    None => return Ok(DecoderStatus::NeedsMore),
                }
            }

            // Push bytes into the active stage decoder.
            let status = match &mut self.stage {
                DecoderStage::DecodingKey(d) =>
                    d.push_bytes(bytes).map_err(GlobalDecodeError::KeyDecode)?,
                DecoderStage::DecodingVersion { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::Version)?,
                DecoderStage::DecodingTxVersion { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::TxVersion)?,
                DecoderStage::DecodingLockTime { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::LockTime)?,
                DecoderStage::DecodingTxModifiable { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::ModifiableFlags)?,
                DecoderStage::DecodingInputCount { ref mut decoder, .. }
                | DecoderStage::DecodingOutputCount { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::Count)?,
                DecoderStage::DecodingXpub { ref mut decoder, .. } => decoder
                    .push_bytes(bytes)
                    .map_err(|e| GlobalDecodeError::Xpub(XpubDecodeError::KeySource(e)))?,
                DecoderStage::DecodingProprietary { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::ProprietaryValue)?,
                DecoderStage::DecodingUnknown { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::UnknownValue)?,
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpEcdhShare { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::SpEcdh)?,
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpDleqProof { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::SpDleq)?,
                DecoderStage::Done(_) => return Ok(DecoderStatus::Ready),
                DecoderStage::DecodingSeparator | DecoderStage::Errored => {
                    panic!("call to push_bytes() in unexpected stage")
                }
            };

            if status.needs_more() {
                return Ok(DecoderStatus::NeedsMore);
            }

            // State transition.
            let old = core::mem::replace(&mut self.stage, DecoderStage::Errored);
            match old {
                DecoderStage::DecodingKey(decoder) => match decoder.end() {
                    Ok(key) => {
                        self.stage = DecoderStage::from_key(key)?;
                    }
                    Err(e) => return Err(GlobalDecodeError::KeyDecode(e)),
                },
                DecoderStage::DecodingVersion { key, decoder } => {
                    let version = decoder.end().map_err(|e| {
                        if let ValueDecoderError::Inner(VersionDecoderError::UnsupportedVersion(
                            v,
                        )) = &e
                        {
                            return GlobalDecodeError::WrongVersion(v.version());
                        }
                        GlobalDecodeError::Version(e)
                    })?;
                    if version != V2 {
                        return Err(GlobalDecodeError::WrongVersion(version.to_u32()));
                    }
                    if self.version.is_some() {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    self.version = Some(version);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTxVersion { key, decoder } => {
                    let v = decoder.end().map_err(GlobalDecodeError::TxVersion)?;
                    if self.tx_version.is_some() {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    self.tx_version = Some(v);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingLockTime { key, decoder } => {
                    let lt = decoder.end().map_err(GlobalDecodeError::LockTime)?;
                    if self.fallback_lock_time.is_some() {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    self.fallback_lock_time = Some(lt);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingInputCount { key, decoder } => {
                    let count = decoder.end().map_err(GlobalDecodeError::Count)?;
                    if self.input_count.is_some() {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    self.input_count = Some(count);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingOutputCount { key, decoder } => {
                    let count = decoder.end().map_err(GlobalDecodeError::Count)?;
                    if self.output_count.is_some() {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    self.output_count = Some(count);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTxModifiable { key, decoder } => {
                    let flags = decoder.end().map_err(GlobalDecodeError::ModifiableFlags)?;
                    if self.tx_modifiable_flags.is_some() {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    self.tx_modifiable_flags = Some(flags);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingXpub { key, decoder } => {
                    let (fingerprint, derivation_path) = decoder
                        .end()
                        .map_err(|e| GlobalDecodeError::Xpub(XpubDecodeError::KeySource(e)))?;
                    let xpub = Xpub::decode(&key.key)
                        .map_err(|e| GlobalDecodeError::Xpub(XpubDecodeError::Key(e)))?;

                    if self.xpubs.contains_key(&xpub) {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }

                    if usize::from(xpub.depth) != derivation_path.len() {
                        return Err(GlobalDecodeError::Xpub(XpubDecodeError::DepthMismatch));
                    }

                    self.xpubs.insert(xpub, (fingerprint, derivation_path));
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingProprietary { key, decoder } => {
                    let value = decoder.end().map_err(GlobalDecodeError::ProprietaryValue)?;
                    let pk = ProprietaryKey::try_from(key).map_err(|_| {
                        GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidProprietaryKey)
                    })?;
                    match self.proprietaries.entry(pk) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(Proprietary(value));
                        }
                        btree_map::Entry::Occupied(e) => {
                            return Err(GlobalDecodeError::DuplicateKey(e.key().to_key()));
                        }
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingUnknown { key, decoder } => {
                    let value = decoder.end().map_err(GlobalDecodeError::UnknownValue)?;
                    if self.unknowns.contains_key(&key) {
                        return Err(GlobalDecodeError::DuplicateKey(key.into_key()));
                    }
                    self.unknowns.insert(key, Unknown(value));
                    self.stage = DecoderStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpEcdhShare { key, decoder } => {
                    let share = decoder.end().map_err(GlobalDecodeError::SpEcdh)?;
                    if key.key.is_empty() {
                        return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(
                            key,
                        )));
                    }
                    let scan_key = CompressedPublicKey::from_slice(&key.key).map_err(|_| {
                        GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key.clone()))
                    })?;
                    match self.sp_ecdh_shares.entry(scan_key) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(share);
                        }
                        btree_map::Entry::Occupied(_) => {
                            return Err(GlobalDecodeError::DuplicateKey(key));
                        }
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpDleqProof { key, decoder } => {
                    let proof = decoder.end().map_err(GlobalDecodeError::SpDleq)?;
                    if key.key.is_empty() {
                        return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(
                            key,
                        )));
                    }
                    let scan_key = CompressedPublicKey::from_slice(&key.key).map_err(|_| {
                        GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key.clone()))
                    })?;
                    match self.sp_dleq_proofs.entry(scan_key) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(proof);
                        }
                        btree_map::Entry::Occupied(_) => {
                            return Err(GlobalDecodeError::DuplicateKey(key));
                        }
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::Done(global) => {
                    self.stage = DecoderStage::Done(global);
                    return Ok(DecoderStatus::Ready);
                }
                DecoderStage::Errored => unreachable!("checked above"),
                DecoderStage::DecodingSeparator => unreachable!("handled before transition"),
            }
        }
    }

    fn end(self) -> Result<Global, Self::Error> {
        match self.stage {
            DecoderStage::Done(global) => Ok(global),
            _ => Err(GlobalDecodeError::EarlyEnd),
        }
    }

    fn read_limit(&self) -> usize {
        match &self.stage {
            DecoderStage::DecodingSeparator => 1,
            DecoderStage::DecodingKey(d) => d.read_limit(),
            DecoderStage::DecodingVersion { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingTxVersion { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingLockTime { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingInputCount { decoder, .. }
            | DecoderStage::DecodingOutputCount { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingTxModifiable { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingXpub { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingProprietary { decoder, .. }
            | DecoderStage::DecodingUnknown { decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            DecoderStage::DecodingSpEcdhShare { decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            DecoderStage::DecodingSpDleqProof { decoder, .. } => decoder.read_limit(),
            DecoderStage::Done(_) | DecoderStage::Errored => 0,
        }
    }
}

/// State of the global map encoder, one key-value pair group per variant.
enum State<'e> {
    Version(VersionKeyValueEncoder<'e>),
    TxVersion(TxVersionPair<'e>),
    FallbackLockTime(FallbackLockTimePair<'e>),
    InputCount(CountPair<'e>),
    OutputCount(CountPair<'e>),
    Flags(FlagsPair<'e>),
    Xpubs(IterEncoder<XpubKeyValueIter<'e>>),
    #[cfg(feature = "silent-payments")]
    Ecdh(IterEncoder<EcdhKeyValueIter<'e>>),
    #[cfg(feature = "silent-payments")]
    Dleq(IterEncoder<DleqKeyValueIter<'e>>),
    Proprietaries(IterEncoder<ProprietaryKeyValueIter<'e>>),
    Unknowns(IterEncoder<UnknownKeyValueIter<'e, GlobalUnknownKey>>),
    Separator(SeparatorEncoder),
}

/// Encoder for the PSBT global map.
pub struct GlobalMapEncoder<'e> {
    global: &'e Global,
    state: State<'e>,
}

impl<'e> GlobalMapEncoder<'e> {
    fn new(global: &'e Global) -> Self {
        let state = State::Version(KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_GLOBAL_VERSION),
            global.version.psbt_encoder(),
        ));
        Self { global, state }
    }

    /// Constructs the next state in field order after the current one, if any.
    fn next_state(&self) -> Option<State<'e>> {
        match &self.state {
            State::Version(_) => Some(State::TxVersion(self.tx_version_key_value())),
            State::TxVersion(_) =>
                if self.global.fallback_lock_time.is_some() {
                    Some(State::FallbackLockTime(self.fallback_key_value()))
                } else {
                    Some(State::InputCount(self.input_count_key_value()))
                },
            State::FallbackLockTime(_) => Some(State::InputCount(self.input_count_key_value())),
            State::InputCount(_) => Some(State::OutputCount(self.output_count_key_value())),
            State::OutputCount(_) => Some(State::Flags(self.flags_key_value())),
            State::Flags(_) => Some(State::Xpubs(self.xpub_iter())),
            State::Xpubs(_) => self.first_collection_after_xpubs(),
            #[cfg(feature = "silent-payments")]
            State::Ecdh(_) => Some(State::Dleq(self.dleq_iter())),
            #[cfg(feature = "silent-payments")]
            State::Dleq(_) => Some(State::Proprietaries(self.proprietary_iter())),
            State::Proprietaries(_) => Some(State::Unknowns(self.unknown_iter())),
            State::Unknowns(_) => Some(State::Separator(SeparatorEncoder::new())),
            State::Separator(_) => None,
        }
    }

    fn tx_version_key_value(&self) -> TxVersionPair<'e> {
        KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_GLOBAL_TX_VERSION),
            self.global.tx_version.psbt_encoder(),
        )
    }

    fn fallback_key_value(&self) -> FallbackLockTimePair<'e> {
        let lock_time = self.global.fallback_lock_time.as_ref().expect("checked by caller");
        KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_GLOBAL_FALLBACK_LOCKTIME),
            lock_time.psbt_encoder(),
        )
    }

    fn input_count_key_value(&self) -> CountPair<'e> {
        KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_GLOBAL_INPUT_COUNT),
            self.global.input_count.psbt_encoder(),
        )
    }

    fn output_count_key_value(&self) -> CountPair<'e> {
        KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_GLOBAL_OUTPUT_COUNT),
            self.global.output_count.psbt_encoder(),
        )
    }

    fn flags_key_value(&self) -> FlagsPair<'e> {
        KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_GLOBAL_TX_MODIFIABLE),
            self.global.tx_modifiable_flags.psbt_encoder(),
        )
    }

    fn xpub_iter(&self) -> IterEncoder<XpubKeyValueIter<'e>> {
        IterEncoder::new(XpubKeyValueIter::new(self.global.xpubs.iter()))
    }

    #[cfg(feature = "silent-payments")]
    fn ecdh_iter(&self) -> IterEncoder<EcdhKeyValueIter<'e>> {
        IterEncoder::new(EcdhKeyValueIter::new(self.global.sp_ecdh_shares.iter()))
    }

    #[cfg(feature = "silent-payments")]
    fn dleq_iter(&self) -> IterEncoder<DleqKeyValueIter<'e>> {
        IterEncoder::new(DleqKeyValueIter::new(self.global.sp_dleq_proofs.iter()))
    }

    fn proprietary_iter(&self) -> IterEncoder<ProprietaryKeyValueIter<'e>> {
        IterEncoder::new(ProprietaryKeyValueIter(self.global.proprietaries.iter()))
    }

    fn unknown_iter(&self) -> IterEncoder<UnknownKeyValueIter<'e, GlobalUnknownKey>> {
        IterEncoder::new(UnknownKeyValueIter::new(&self.global.unknowns))
    }

    /// Returns the first collection state after the xpubs group.
    fn first_collection_after_xpubs(&self) -> Option<State<'e>> {
        #[cfg(feature = "silent-payments")]
        {
            Some(State::Ecdh(self.ecdh_iter()))
        }
        #[cfg(not(feature = "silent-payments"))]
        {
            Some(State::Proprietaries(self.proprietary_iter()))
        }
    }
}

impl Encoder for GlobalMapEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        match &self.state {
            State::Version(e) => e.current_chunk(),
            State::TxVersion(e) => e.current_chunk(),
            State::FallbackLockTime(e) => e.current_chunk(),
            State::InputCount(e) => e.current_chunk(),
            State::OutputCount(e) => e.current_chunk(),
            State::Flags(e) => e.current_chunk(),
            State::Xpubs(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            State::Ecdh(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            State::Dleq(e) => e.current_chunk(),
            State::Proprietaries(e) => e.current_chunk(),
            State::Unknowns(e) => e.current_chunk(),
            State::Separator(e) => e.current_chunk(),
        }
    }

    fn advance(&mut self) -> EncoderStatus {
        let finished = match &mut self.state {
            State::Version(e) => e.advance().has_finished(),
            State::TxVersion(e) => e.advance().has_finished(),
            State::FallbackLockTime(e) => e.advance().has_finished(),
            State::InputCount(e) => e.advance().has_finished(),
            State::OutputCount(e) => e.advance().has_finished(),
            State::Flags(e) => e.advance().has_finished(),
            State::Xpubs(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            State::Ecdh(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            State::Dleq(e) => e.advance().has_finished(),
            State::Proprietaries(e) => e.advance().has_finished(),
            State::Unknowns(e) => e.advance().has_finished(),
            State::Separator(e) => e.advance().has_finished(),
        };

        if finished {
            loop {
                match self.next_state() {
                    Some(next) => self.state = next,
                    None => return EncoderStatus::Finished,
                }
                // Hop past any empty groups (e.g. an empty collection iterator).
                if !self.current_chunk().is_empty() {
                    return EncoderStatus::HasMore;
                }
            }
        }
        EncoderStatus::HasMore
    }
}

impl PsbtEncode for Global {
    type Encoder<'e> = GlobalMapEncoder<'e>;

    fn psbt_encoder(&self) -> Self::Encoder<'_> {
        // `<global-map> := <keypair>* <PSBT_SEPARATOR>`
        GlobalMapEncoder::new(self)
    }
}

/// Error combining two global maps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CombineError {
    /// The version numbers are not the same.
    VersionMismatch {
        /// Attempted to combine a PSBT with `this` version.
        this: Version,
        /// Into a PSBT with `that` version.
        that: Version,
    },
    /// The transaction version numbers are not the same.
    TxVersionMismatch {
        /// Attempted to combine a PSBT with `this` tx version.
        this: transaction::Version,
        /// Into a PSBT with `that` tx version.
        that: transaction::Version,
    },
}

impl fmt::Display for CombineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VersionMismatch { ref this, ref that } => {
                write!(f, "combine two PSBTs with different versions: {:?} {:?}", this, that)
            }
            Self::TxVersionMismatch { ref this, ref that } => {
                write!(f, "combine two PSBTs with different tx versions: {:?} {:?}", this, that)
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CombineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::VersionMismatch { .. } | Self::TxVersionMismatch { .. } => None,
        }
    }
}

/// Encoder for an input or output count key-value pair (PSBT_GLOBAL_INPUT_COUNT / PSBT_GLOBAL_OUTPUT_COUNT).
pub(crate) type CountPair<'e> = KeyValueEncoder<CompactSizeEncoder, CountEncoder<'e>>;
/// Encoder for the tx modifiable flags key-value pair (PSBT_GLOBAL_TX_MODIFIABLE).
pub(crate) type FlagsPair<'e> = KeyValueEncoder<CompactSizeEncoder, TxModifiableFlagsEncoder<'e>>;
/// Decoder for a count value (PSBT_GLOBAL_INPUT_COUNT / PSBT_GLOBAL_OUTPUT_COUNT).
pub(crate) type CountValueDecoder = ValueDecoder<Count>;
/// Decoder for the tx modifiable flags value (PSBT_GLOBAL_TX_MODIFIABLE).
pub(crate) type FlagsValueDecoder = ValueDecoder<TxModifiableFlags>;
/// Encoder for the version key-value pair (PSBT_GLOBAL_VERSION).
pub(crate) type VersionKeyValueEncoder<'e> =
    KeyValueEncoder<CompactSizeEncoder, VersionEncoder<'e>>;
/// Decoder for the version value (PSBT_GLOBAL_VERSION).
pub(crate) type VersionValueDecoder = ValueDecoder<Version>;
/// Iterator yielding xpub key-value encoders (PSBT_GLOBAL_XPUB).
pub(crate) type XpubKeyValueIter<'e> =
    KeyValueIter<btree_map::Iter<'e, Xpub, KeySource>, PSBT_GLOBAL_XPUB>;
/// Encoder for the fallback locktime key-value pair (PSBT_GLOBAL_FALLBACK_LOCKTIME).
pub(crate) type FallbackLockTimePair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <absolute::LockTime as PsbtEncode>::Encoder<'e>>;
/// Decoder for the fallback locktime value (PSBT_GLOBAL_FALLBACK_LOCKTIME).
pub(crate) type FallbackLockTimeValueDecoder = ValueDecoder<absolute::LockTime>;
/// Encoder for the transaction version key-value pair (PSBT_GLOBAL_TX_VERSION).
pub(crate) type TxVersionPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <bitcoin::transaction::Version as PsbtEncode>::Encoder<'e>>;
/// Decoder for the transaction version value (PSBT_GLOBAL_TX_VERSION).
pub(crate) type TxVersionValueDecoder = ValueDecoder<bitcoin::transaction::Version>;
/// Iterator yielding ECDH share key-value encoders (PSBT_GLOBAL_SP_ECDH_SHARE).
#[cfg(feature = "silent-payments")]
pub(crate) type EcdhKeyValueIter<'e> = KeyValueIter<
    btree_map::Iter<'e, CompressedPublicKey, CompressedPublicKey>,
    PSBT_GLOBAL_SP_ECDH_SHARE,
>;
/// Iterator yielding DLEQ proof key-value encoders (PSBT_GLOBAL_SP_DLEQ).
#[cfg(feature = "silent-payments")]
pub(crate) type DleqKeyValueIter<'e> =
    KeyValueIter<btree_map::Iter<'e, CompressedPublicKey, DleqProof>, PSBT_GLOBAL_SP_DLEQ>;

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::str::FromStr;

    use super::*;
    use crate::encoding::encode_to_vec;

    fn sample_xpub() -> Xpub {
        Xpub::from_str(
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        )
        .unwrap()
    }

    // Asserts the encoder round-trips
    fn check_global(global: &Global) {
        let encoded = encode_to_vec(global);
        assert_eq!(encoded.last(), Some(&PSBT_SEPARATOR), "global map must end with separator");

        let mut slice: &[u8] = &encoded;
        let mut decoder = GlobalDecoder::default();
        decoder.push_bytes(&mut slice).unwrap();
        let decoded = decoder.end().unwrap();
        assert_eq!(decoded, global.clone());
    }

    #[test]
    fn encode_default() {
        let global = Global::default();
        check_global(&global);
    }

    #[test]
    fn encode_nonempty() {
        let global = Global::default();
        let bytes = encode_to_vec(&global);
        assert!(!bytes.is_empty());
        assert!(bytes.len() > 1, "map must have at least one keypair before separator");
        assert_eq!(bytes.last(), Some(&PSBT_SEPARATOR), "global map must end with separator");
    }

    #[test]
    fn read_limit_lifecycle() {
        let global = Global::default();
        let bytes = crate::encoding::encode_to_vec(&global);

        let mut decoder = GlobalDecoder::default();
        assert_eq!(decoder.read_limit(), 1, "fresh decoder should request bytes");

        let mut remaining = &bytes[..];
        assert!(decoder.push_bytes(&mut remaining).unwrap().is_ready());
        assert_eq!(decoder.read_limit(), 0, "completed decoder should request no bytes");
    }

    #[test]
    fn encode_fallback_locktime() {
        let global = Global {
            fallback_lock_time: Some(absolute::LockTime::from_consensus(500)),
            ..Default::default()
        };

        check_global(&global);
    }

    #[test]
    fn encode_xpubs() {
        let mut global = Global::default();
        let key_source: KeySource =
            (Fingerprint::from([0x42, 0x99, 0x69, 0xf0]), DerivationPath::default());
        global.xpubs.insert(sample_xpub(), key_source);

        check_global(&global);
    }

    #[test]
    fn encode_proprietaries_and_unknowns() {
        let mut global = Global::default();
        global.proprietaries.insert(
            ProprietaryKey { prefix: b"test".to_vec(), subtype: 0x42, key: vec![1, 2, 3] },
            Proprietary(vec![0xde, 0xad]),
        );
        global.unknowns.insert(
            GlobalUnknownKey::new(Key { type_value: 0x51, key: vec![0xaa, 0xbb] }).unwrap(),
            Unknown(vec![0xcc, 0xdd]),
        );

        check_global(&global);
    }

    #[test]
    #[cfg(feature = "silent-payments")]
    fn encode_silent_payments() {
        use core::str::FromStr;

        use crate::silent_payments::DleqProof;

        let mut global = Global::default();
        let compressed = bitcoin::CompressedPublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap();

        global.sp_ecdh_shares.insert(compressed, compressed);
        global.sp_dleq_proofs.insert(compressed, DleqProof([0x42; 64]));

        check_global(&global);
    }

    #[test]
    #[cfg(feature = "silent-payments")]
    fn decode_rejects_unproved_global_ecdh_share() {
        // This share/proof pair is from a valid BIP-375 test vector.
        const SCAN_A: [u8; 33] = [
            0x02, 0x7a, 0x48, 0x7f, 0xc1, 0x9f, 0xb7, 0x69, 0x87, 0x7b, 0x87, 0x42, 0xd6, 0xea,
            0x18, 0x11, 0x8f, 0x3c, 0x4e, 0x72, 0xb1, 0xea, 0x8c, 0x6d, 0xe6, 0x02, 0xa7, 0xad,
            0x4a, 0x41, 0xdb, 0xe0, 0x68,
        ];
        const SHARE_A: [u8; 33] = [
            0x02, 0xd3, 0x26, 0x27, 0x23, 0x35, 0x26, 0x07, 0xe8, 0x4f, 0xca, 0xf7, 0x65, 0x1f,
            0x8d, 0x2d, 0x63, 0x7e, 0x02, 0x0a, 0xea, 0x86, 0xdf, 0xad, 0x80, 0xd3, 0x06, 0xcd,
            0x4f, 0x48, 0xcf, 0xcc, 0x62,
        ];
        const PROOF_A: [u8; 64] = [
            0xc6, 0x53, 0xb7, 0x1f, 0x94, 0x68, 0x18, 0xa9, 0x5b, 0xdc, 0x39, 0xf0, 0x91, 0x84,
            0x45, 0xbc, 0x90, 0x3a, 0x08, 0x76, 0xb7, 0x38, 0x06, 0x0e, 0x9e, 0x5d, 0xb1, 0xdc,
            0xec, 0x30, 0xab, 0xdf, 0x54, 0xe0, 0xb5, 0xf1, 0x78, 0x57, 0x3f, 0x51, 0x19, 0xde,
            0x71, 0xaa, 0x63, 0xad, 0x19, 0xb4, 0x49, 0xe3, 0xbc, 0xb6, 0x54, 0x63, 0x93, 0x6c,
            0x8b, 0xae, 0xea, 0x4d, 0x91, 0x73, 0x92, 0xb9,
        ];
        const SCAN_B: [u8; 33] = [
            0x03, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ];

        let mut global = Global::default();
        global.sp_ecdh_shares.insert(
            CompressedPublicKey::from_slice(&SCAN_A).unwrap(),
            CompressedPublicKey::from_slice(&SHARE_A).unwrap(),
        );
        // A second share without a matching proof: the share and proof key
        // sets must be equal for the map to decode.
        global.sp_ecdh_shares.insert(
            CompressedPublicKey::from_slice(&SCAN_B).unwrap(),
            CompressedPublicKey::from_slice(&SCAN_B).unwrap(),
        );
        global
            .sp_dleq_proofs
            .insert(CompressedPublicKey::from_slice(&SCAN_A).unwrap(), DleqProof::from(PROOF_A));

        let encoded = encode_to_vec(&global);
        let mut decoder = GlobalDecoder::default();
        let mut remaining = &encoded[..];
        let err = decoder
            .push_bytes(&mut remaining)
            .expect_err("decoding must reject an ECDH share without a matching proof");
        assert!(matches!(err, GlobalDecodeError::SpFieldMismatch));
    }

    #[test]
    fn read_limit_expands_for_newtype_decoders() {
        // ValueDecoder wraps a decoder with non-trivial read_limit.
        assert!(ValueDecoder::<Count>::default().read_limit() > 1);
        assert!(FlagsValueDecoder::default().read_limit() > 1);
        assert!(CountValueDecoder::default().read_limit() > 1);
    }

    #[test]
    fn excluded_key_type_is_rejected() {
        // PSBT_GLOBAL_UNSIGNED_TX (0x00) should not be accepted as a valid global key.
        let key = Key { type_value: 0x00, key: vec![] };
        let err = DecoderStage::from_key(key).unwrap_err();
        match err {
            GlobalDecodeError::KeyDecode(KeyDecodeError::ExcludedKey { key_type_value: v }) => {
                assert_eq!(v, 0x00)
            }
            _ => panic!("expected ExcludedKey, got {:?}", err),
        }
    }

    #[test]
    fn xpub_value_too_short() {
        // An xpub value must be at least 4 bytes (fingerprint).
        let mut decoder = GlobalDecoder::default();
        let key_type = crate::consts::PSBT_GLOBAL_XPUB;
        let xpub = sample_xpub();
        let encoded = crate::encoding::encode_to_vec(&xpub);
        // Key: compact_size(len) | key_type | xpub_bytes
        let key_body = [&[key_type as u8][..], &encoded].concat();
        let mut data = vec![];
        // key-len compact size
        data.push(key_body.len() as u8);
        data.extend_from_slice(&key_body);
        // value-len compact size: 3 bytes (too short)
        data.push(0x03);
        data.extend_from_slice(&[0xde, 0xad, 0xbe]);
        // separator
        data.push(PSBT_SEPARATOR);
        let res = decoder.push_bytes(&mut data.as_slice());
        assert!(
            matches!(res, Err(GlobalDecodeError::Xpub(_))),
            "expected Xpub error for xpub value too short, got {:?}",
            res,
        );
    }

    #[test]
    fn xpub_depth_mismatch() {
        // A depth-0 master xpub must not carry a non-empty origin path.
        let mut decoder = GlobalDecoder::default();
        let key_type = crate::consts::PSBT_GLOBAL_XPUB;
        let xpub = sample_xpub();
        let encoded = crate::encoding::encode_to_vec(&xpub);
        // Key: compact_size(len) | key_type | xpub_bytes
        let key_body = [&[key_type as u8][..], &encoded].concat();
        let mut data = vec![];
        data.push(key_body.len() as u8);
        data.extend_from_slice(&key_body);
        // Value: 4-byte fingerprint + one 4-byte path element.
        data.push(0x08);
        data.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        data.push(PSBT_SEPARATOR);
        let res = decoder.push_bytes(&mut data.as_slice());
        assert!(
            matches!(res, Err(GlobalDecodeError::Xpub(XpubDecodeError::DepthMismatch))),
            "expected DepthMismatch, got {:?}",
            res,
        );
    }

    #[test]
    fn key_data_validation() {
        let cases: &[(u64, bool)] = &[
            (PSBT_GLOBAL_VERSION, true),
            (PSBT_GLOBAL_TX_VERSION, true),
            (PSBT_GLOBAL_FALLBACK_LOCKTIME, true),
            (PSBT_GLOBAL_INPUT_COUNT, true),
            (PSBT_GLOBAL_OUTPUT_COUNT, true),
            (PSBT_GLOBAL_TX_MODIFIABLE, true),
            (PSBT_GLOBAL_XPUB, false),
            (PSBT_GLOBAL_PROPRIETARY, false),
            #[cfg(feature = "silent-payments")]
            (PSBT_GLOBAL_SP_ECDH_SHARE, false),
            #[cfg(feature = "silent-payments")]
            (PSBT_GLOBAL_SP_DLEQ, false),
        ];
        for &(type_value, is_unkeyed) in cases {
            let key = Key { type_value, key: alloc::vec![0x42] };
            if is_unkeyed {
                assert!(
                    matches!(
                        DecoderStage::from_key(key).unwrap_err(),
                        GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(_))
                    ),
                    "type {type_value:#04x} should reject non-empty key data"
                );
            } else {
                let stage = DecoderStage::from_key(key).unwrap();
                assert!(
                    !matches!(stage, DecoderStage::DecodingUnknown { .. }),
                    "type {type_value:#04x} should route to a specific stage"
                );
            }
        }
    }
}
