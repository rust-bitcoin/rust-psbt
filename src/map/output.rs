// SPDX-License-Identifier: CC0-1.0

use alloc::collections::{btree_map, BTreeMap};
use alloc::vec::Vec;
use core::convert::TryFrom;
use core::fmt;

use bitcoin::bip32::KeySource;
use bitcoin::key::{PublicKey, XOnlyPublicKey};
use bitcoin::taproot::{TapLeafHash, TapTree};
use bitcoin::{Amount, ScriptBuf, TxOut};
#[cfg(feature = "silent-payments")]
use bitcoin_consensus_encoding::ArrayEncoder;
use bitcoin_consensus_encoding::{
    ByteVecDecoder, CompactSizeEncoder, Decode, Decoder, DecoderStatus, Encoder, EncoderStatus,
    ExactVecDecoderWith, IterEncoder,
};

use super::framing::{KeyValueEncoder, KeyValueIter, ValueDecoder};
use super::{
    Key, KeyDecoder, Proprietary, ProprietaryKey, ProprietaryKeyValueIter, ScriptPair,
    SeparatorEncoder, TapInternalKeyPair, Unknown, UnknownKey, UnknownKeyValueIter,
};
use crate::consts::{
    PSBT_OUT_AMOUNT, PSBT_OUT_BIP32_DERIVATION, PSBT_OUT_PROPRIETARY, PSBT_OUT_REDEEM_SCRIPT,
    PSBT_OUT_SCRIPT, PSBT_OUT_TAP_BIP32_DERIVATION, PSBT_OUT_TAP_INTERNAL_KEY, PSBT_OUT_TAP_TREE,
    PSBT_OUT_WITNESS_SCRIPT,
};
#[cfg(feature = "silent-payments")]
use crate::consts::{PSBT_OUT_SP_V0_INFO, PSBT_OUT_SP_V0_LABEL};
use crate::encoding::codecs::key_source::KeySourceDecoder;
use crate::encoding::codecs::{TapTreeDecoder, TapTreeEncoder};
use crate::encoding::PsbtEncode;
use crate::error::write_err;
use crate::map::error::{InvalidUnknownKeyError, KeyDecodeError, OutputDecodeError};
#[cfg(feature = "silent-payments")]
use crate::silent_payments::{SpV0Info, SpV0Label};
use crate::tap_key_origin::TapKeyOriginDecoder;

/// Recognized PSBT output key types (v2, BIP-370).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub(crate) enum OutputKeyType {
    RedeemScript = PSBT_OUT_REDEEM_SCRIPT,
    WitnessScript = PSBT_OUT_WITNESS_SCRIPT,
    Bip32Derivation = PSBT_OUT_BIP32_DERIVATION,
    Amount = PSBT_OUT_AMOUNT,
    Script = PSBT_OUT_SCRIPT,
    TapInternalKey = PSBT_OUT_TAP_INTERNAL_KEY,
    TapTree = PSBT_OUT_TAP_TREE,
    TapBip32Derivation = PSBT_OUT_TAP_BIP32_DERIVATION,
    #[cfg(feature = "silent-payments")]
    SpV0Info = PSBT_OUT_SP_V0_INFO,
    #[cfg(feature = "silent-payments")]
    SpV0Label = PSBT_OUT_SP_V0_LABEL,
    Proprietary = PSBT_OUT_PROPRIETARY,
}

impl OutputKeyType {
    pub(crate) fn from_u64(v: u64) -> Option<Self> {
        match v {
            PSBT_OUT_REDEEM_SCRIPT => Some(Self::RedeemScript),
            PSBT_OUT_WITNESS_SCRIPT => Some(Self::WitnessScript),
            PSBT_OUT_BIP32_DERIVATION => Some(Self::Bip32Derivation),
            PSBT_OUT_AMOUNT => Some(Self::Amount),
            PSBT_OUT_SCRIPT => Some(Self::Script),
            PSBT_OUT_TAP_INTERNAL_KEY => Some(Self::TapInternalKey),
            PSBT_OUT_TAP_TREE => Some(Self::TapTree),
            PSBT_OUT_TAP_BIP32_DERIVATION => Some(Self::TapBip32Derivation),
            #[cfg(feature = "silent-payments")]
            PSBT_OUT_SP_V0_INFO => Some(Self::SpV0Info),
            #[cfg(feature = "silent-payments")]
            PSBT_OUT_SP_V0_LABEL => Some(Self::SpV0Label),
            PSBT_OUT_PROPRIETARY => Some(Self::Proprietary),
            _ => None,
        }
    }
}

/// A key in an output map whose type value is not recognized.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "Key"))]
pub struct OutputUnknownKey(Key);

impl TryFrom<Key> for OutputUnknownKey {
    type Error = InvalidUnknownKeyError;
    fn try_from(key: Key) -> Result<Self, Self::Error> {
        if OutputKeyType::from_u64(key.type_value).is_some() {
            return Err(InvalidUnknownKeyError(key.type_value));
        }
        Ok(Self(key))
    }
}

impl OutputUnknownKey {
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

impl UnknownKey for OutputUnknownKey {
    fn type_value(&self) -> u64 { self.0.type_value }
    fn key_data(&self) -> &[u8] { &self.0.key }
}

/// A key-value map for an output of the corresponding index in the unsigned
/// transaction.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Output {
    /// The output's amount (serialized as satoshis).
    pub amount: Amount,
    /// The script for this output, also known as the scriptPubKey.
    pub script_pubkey: ScriptBuf,
    /// The redeem script for this output.
    pub redeem_script: Option<ScriptBuf>,
    /// The witness script for this output.
    pub witness_script: Option<ScriptBuf>,
    /// A map from public keys needed to spend this output to their
    /// corresponding master key fingerprints and derivation paths.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub bip32_derivations: BTreeMap<PublicKey, KeySource>,
    /// The internal pubkey.
    pub tap_internal_key: Option<XOnlyPublicKey>,
    /// Taproot Output tree.
    pub tap_tree: Option<TapTree>,
    /// Map of tap root x only keys to origin info and leaf hashes contained in it.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub tap_key_origins: BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
    /// BIP-375: Silent payment v0 address info.
    #[cfg(feature = "silent-payments")]
    pub sp_v0_info: Option<SpV0Info>,
    /// BIP-375: Silent payment v0 label.
    #[cfg(feature = "silent-payments")]
    pub sp_v0_label: Option<u32>,
    /// Proprietary key-value pairs for this output.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub proprietaries: BTreeMap<ProprietaryKey, Proprietary>,
    /// Unknown key-value pairs for this output.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub unknowns: BTreeMap<OutputUnknownKey, Unknown>,
}

impl Output {
    /// Creates a new [`Output`] using `utxo`.
    pub fn new(utxo: TxOut) -> Self {
        Self {
            amount: utxo.value,
            script_pubkey: utxo.script_pubkey,
            redeem_script: None,
            witness_script: None,
            bip32_derivations: BTreeMap::new(),
            tap_internal_key: None,
            tap_tree: None,
            tap_key_origins: BTreeMap::new(),
            #[cfg(feature = "silent-payments")]
            sp_v0_info: None,
            #[cfg(feature = "silent-payments")]
            sp_v0_label: None,
            proprietaries: BTreeMap::new(),
            unknowns: BTreeMap::new(),
        }
    }

    /// Creates the [`TxOut`] associated with this `Output`.
    pub(crate) fn tx_out(&self) -> TxOut {
        TxOut { value: self.amount, script_pubkey: self.script_pubkey.clone() }
    }

    /// Checks this output against the BIP-375 rules for an output map.
    ///
    /// BIP-370 requires `PSBT_OUT_SCRIPT` to be present in every output map; its absence is
    /// caught while decoding. BIP-375 requires the `sp_v0_info` whenever a label is present.
    ///
    /// This is the single definition of that rule. Decoding applies it to every output it
    /// parses, and the Constructor role applies it to every output it is handed.
    pub fn validate(&self) -> Result<(), ValidationError> {
        #[cfg(feature = "silent-payments")]
        if self.sp_v0_label.is_some() && self.sp_v0_info.is_none() {
            return Err(ValidationError::SpLabelWithoutInfo);
        }

        Ok(())
    }

    /// Creates the [`TxOut`] used for PSBT unique identification.
    pub(crate) fn id_tx_out(&self) -> TxOut {
        #[cfg(feature = "silent-payments")]
        if let Some(info) = self.sp_v0_info {
            // BIP-375: "a zero byte for the version, followed by the 33 bytes of the scan key
            // and then 33 bytes for the spend key."
            let mut bytes = Vec::with_capacity(67);
            bytes.push(0);
            bytes.extend_from_slice(&info.scan_key().to_bytes());
            bytes.extend_from_slice(&info.spend_key().to_bytes());
            return TxOut { value: self.amount, script_pubkey: ScriptBuf::from_bytes(bytes) };
        }

        self.tx_out()
    }

    /// Combines this [`Output`] with `other` `Output` (as described by BIP 174).
    pub fn combine(&mut self, other: Self) -> Result<(), CombineError> {
        if self.amount != other.amount {
            return Err(CombineError::AmountMismatch { this: self.amount, that: other.amount });
        }

        if self.script_pubkey != other.script_pubkey {
            return Err(CombineError::ScriptPubkeyMismatch {
                this: self.script_pubkey.clone(),
                that: other.script_pubkey,
            });
        }

        #[cfg(feature = "silent-payments")]
        if let (Some(this), Some(that)) = (&self.sp_v0_info, &other.sp_v0_info) {
            if this != that {
                return Err(CombineError::SpV0InfoMismatch);
            }
        }

        other.validate().map_err(CombineError::OutputValidation)?;

        v2_combine_option!(redeem_script, self, other);
        v2_combine_option!(witness_script, self, other);
        v2_combine_map!(bip32_derivations, self, other);
        v2_combine_option!(tap_internal_key, self, other);
        v2_combine_option!(tap_tree, self, other);
        v2_combine_map!(tap_key_origins, self, other);
        #[cfg(feature = "silent-payments")]
        v2_combine_option!(sp_v0_info, self, other);
        #[cfg(feature = "silent-payments")]
        v2_combine_option!(sp_v0_label, self, other);
        v2_combine_map!(proprietaries, self, other);
        v2_combine_map!(unknowns, self, other);

        Ok(())
    }
}

/// Push-based decoder for a single PSBT output map.
#[derive(Debug, Default)]
pub struct OutputDecoder {
    stage: DecoderStage,
    amount: Option<Amount>,
    script_pubkey: Option<ScriptBuf>,
    redeem_script: Option<ScriptBuf>,
    witness_script: Option<ScriptBuf>,
    bip32_derivations: BTreeMap<PublicKey, KeySource>,
    tap_internal_key: Option<XOnlyPublicKey>,
    tap_tree: Option<TapTree>,
    tap_key_origins: BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
    #[cfg(feature = "silent-payments")]
    sp_v0_info: Option<SpV0Info>,
    #[cfg(feature = "silent-payments")]
    sp_v0_label: Option<u32>,
    proprietaries: BTreeMap<ProprietaryKey, Proprietary>,
    unknowns: BTreeMap<OutputUnknownKey, Unknown>,
}

#[derive(Debug, Default)]
#[allow(clippy::large_enum_variant)]
enum DecoderStage {
    #[default]
    DecodingSeparator,
    DecodingKey(KeyDecoder),
    DecodingAmount {
        key: Key,
        decoder: ValueDecoder<Amount>,
    },
    DecodingScript {
        key: Key,
        decoder: <ScriptBuf as Decode>::Decoder,
    },
    DecodingRedeemScript {
        key: Key,
        decoder: <ScriptBuf as Decode>::Decoder,
    },
    DecodingWitnessScript {
        key: Key,
        decoder: <ScriptBuf as Decode>::Decoder,
    },
    DecodingBip32Derivation {
        key: Key,
        decoder: KeySourceDecoder,
    },
    DecodingTapInternalKey {
        key: Key,
        decoder: ValueDecoder<XOnlyPublicKey>,
    },
    DecodingTapTree {
        key: Key,
        decoder: TapTreeDecoder,
    },
    DecodingTapBip32Derivation {
        key: Key,
        decoder: TapKeyOriginDecoder,
    },
    #[cfg(feature = "silent-payments")]
    DecodingSpV0Info {
        key: Key,
        decoder: ValueDecoder<SpV0Info>,
    },
    #[cfg(feature = "silent-payments")]
    DecodingSpV0Label {
        key: Key,
        decoder: ValueDecoder<SpV0Label>,
    },
    DecodingProprietary {
        key: Key,
        decoder: ByteVecDecoder,
    },
    DecodingUnknown {
        key: OutputUnknownKey,
        decoder: ByteVecDecoder,
    },
    Done(Output),
    Errored,
}

impl DecoderStage {
    fn from_key(key: Key) -> Result<Self, OutputDecodeError> {
        match OutputKeyType::from_u64(key.type_value) {
            Some(OutputKeyType::Amount) => {
                if !key.key.is_empty() {
                    return Err(OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingAmount { key, decoder: ValueDecoder::default() })
            }
            Some(OutputKeyType::Script) => {
                if !key.key.is_empty() {
                    return Err(OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingScript { key, decoder: Default::default() })
            }
            Some(OutputKeyType::RedeemScript) => {
                if !key.key.is_empty() {
                    return Err(OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingRedeemScript { key, decoder: Default::default() })
            }
            Some(OutputKeyType::WitnessScript) => {
                if !key.key.is_empty() {
                    return Err(OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingWitnessScript { key, decoder: Default::default() })
            }
            Some(OutputKeyType::Bip32Derivation) =>
                Ok(Self::DecodingBip32Derivation { key, decoder: KeySourceDecoder::default() }),
            Some(OutputKeyType::TapInternalKey) => {
                if !key.key.is_empty() {
                    return Err(OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingTapInternalKey { key, decoder: ValueDecoder::default() })
            }
            Some(OutputKeyType::TapTree) => {
                if !key.key.is_empty() {
                    return Err(OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingTapTree { key, decoder: TapTreeDecoder::default() })
            }
            Some(OutputKeyType::TapBip32Derivation) => Ok(Self::DecodingTapBip32Derivation {
                key,
                decoder: TapKeyOriginDecoder::default(),
            }),
            #[cfg(feature = "silent-payments")]
            Some(OutputKeyType::SpV0Info) => {
                if !key.key.is_empty() {
                    return Err(OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingSpV0Info { key, decoder: ValueDecoder::default() })
            }
            #[cfg(feature = "silent-payments")]
            Some(OutputKeyType::SpV0Label) => {
                if !key.key.is_empty() {
                    return Err(OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingSpV0Label { key, decoder: ValueDecoder::default() })
            }
            Some(OutputKeyType::Proprietary) =>
                Ok(Self::DecodingProprietary { key, decoder: ByteVecDecoder::new() }),
            None => {
                let key =
                    OutputUnknownKey::new(key).map_err(OutputDecodeError::InvalidUnknownKey)?;
                Ok(Self::DecodingUnknown { key, decoder: ByteVecDecoder::new() })
            }
        }
    }
}

impl crate::encoding::PsbtDecode for Output {
    type Decoder = OutputDecoder;
}

impl Decoder for OutputDecoder {
    type Output = Output;
    type Error = OutputDecodeError;

    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<DecoderStatus, Self::Error> {
        use crate::consts::PSBT_SEPARATOR;

        if matches!(&self.stage, DecoderStage::Done(_)) {
            return Ok(DecoderStatus::Ready);
        }

        loop {
            if matches!(&self.stage, DecoderStage::DecodingSeparator) {
                match bytes.split_first() {
                    Some((&PSBT_SEPARATOR, rest)) => {
                        *bytes = rest;
                        let amount = self.amount.take().ok_or(OutputDecodeError::MissingAmount)?;
                        #[cfg(not(feature = "silent-payments"))]
                        let script_pubkey = self
                            .script_pubkey
                            .take()
                            .ok_or(OutputDecodeError::MissingScriptPubkey)?;
                        #[cfg(feature = "silent-payments")]
                        let script_pubkey = match self.script_pubkey.take() {
                            Some(s) => s,
                            None if self.sp_v0_info.is_some() => ScriptBuf::new(),
                            None => return Err(OutputDecodeError::MissingScriptPubkey),
                        };
                        let output = Output {
                            amount,
                            script_pubkey,
                            redeem_script: self.redeem_script.take(),
                            witness_script: self.witness_script.take(),
                            bip32_derivations: core::mem::take(&mut self.bip32_derivations),
                            tap_internal_key: self.tap_internal_key.take(),
                            tap_tree: self.tap_tree.take(),
                            tap_key_origins: core::mem::take(&mut self.tap_key_origins),
                            #[cfg(feature = "silent-payments")]
                            sp_v0_info: self.sp_v0_info.take(),
                            #[cfg(feature = "silent-payments")]
                            sp_v0_label: self.sp_v0_label.take(),
                            proprietaries: core::mem::take(&mut self.proprietaries),
                            unknowns: core::mem::take(&mut self.unknowns),
                        };
                        output.validate().map_err(OutputDecodeError::Validation)?;
                        self.stage = DecoderStage::Done(output);
                        return Ok(DecoderStatus::Ready);
                    }
                    Some((_, _)) => {
                        self.stage = DecoderStage::DecodingKey(KeyDecoder::default());
                    }
                    None => return Ok(DecoderStatus::NeedsMore),
                }
            }

            let status = match &mut self.stage {
                DecoderStage::DecodingKey(d) =>
                    d.push_bytes(bytes).map_err(OutputDecodeError::KeyDecode)?,
                DecoderStage::DecodingAmount { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::Amount)?,
                DecoderStage::DecodingTapInternalKey { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::TapInternalKey)?,
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpV0Info { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::SpV0Info)?,
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpV0Label { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::SpV0Label)?,
                DecoderStage::DecodingScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::Script)?,
                DecoderStage::DecodingRedeemScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::RedeemScript)?,
                DecoderStage::DecodingWitnessScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::WitnessScript)?,
                DecoderStage::DecodingBip32Derivation { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::Bip32Derivation)?,
                DecoderStage::DecodingTapTree { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::TapTree)?,
                DecoderStage::DecodingTapBip32Derivation { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::TapBip32Derivation)?,
                DecoderStage::DecodingProprietary { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::ProprietaryValue)?,
                DecoderStage::DecodingUnknown { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::UnknownValue)?,
                DecoderStage::Done(_) => return Ok(DecoderStatus::Ready),
                DecoderStage::DecodingSeparator | DecoderStage::Errored => {
                    panic!("push_bytes in unexpected stage")
                }
            };

            if status.needs_more() {
                return Ok(DecoderStatus::NeedsMore);
            }

            let old = core::mem::replace(&mut self.stage, DecoderStage::Errored);
            match old {
                DecoderStage::DecodingKey(decoder) => {
                    let key = decoder.end().map_err(OutputDecodeError::KeyDecode)?;
                    self.stage = DecoderStage::from_key(key)?;
                }
                DecoderStage::DecodingAmount { key, decoder } => {
                    let amount = decoder.end().map_err(OutputDecodeError::Amount)?;
                    if self.amount.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.amount = Some(amount);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingScript { key, decoder } => {
                    let script = decoder.end().map_err(OutputDecodeError::Script)?;
                    if self.script_pubkey.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.script_pubkey = Some(script);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingRedeemScript { key, decoder } => {
                    let script = decoder.end().map_err(OutputDecodeError::RedeemScript)?;
                    if self.redeem_script.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.redeem_script = Some(script);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingWitnessScript { key, decoder } => {
                    let script = decoder.end().map_err(OutputDecodeError::WitnessScript)?;
                    if self.witness_script.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.witness_script = Some(script);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingBip32Derivation { key, decoder } => {
                    let ks = decoder.end().map_err(OutputDecodeError::Bip32Derivation)?;
                    let pk = PublicKey::from_slice(&key.key)
                        .map_err(OutputDecodeError::InvalidPublicKey)?;
                    match self.bip32_derivations.entry(pk) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(ks);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(OutputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTapInternalKey { key, decoder } => {
                    let xonly = decoder.end().map_err(OutputDecodeError::TapInternalKey)?;
                    if self.tap_internal_key.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.tap_internal_key = Some(xonly);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTapTree { key, decoder } => {
                    let tree = decoder.end().map_err(OutputDecodeError::TapTree)?;
                    if self.tap_tree.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.tap_tree = Some(tree);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTapBip32Derivation { key, decoder } => {
                    let pair = decoder.end().map_err(OutputDecodeError::TapBip32Derivation)?;
                    let xonly = XOnlyPublicKey::from_slice(&key.key)
                        .map_err(|_| OutputDecodeError::InvalidXOnlyPublicKey)?;
                    match self.tap_key_origins.entry(xonly) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(pair);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(OutputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpV0Info { key, decoder } => {
                    let info = decoder.end().map_err(OutputDecodeError::SpV0Info)?;
                    if self.sp_v0_info.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.sp_v0_info = Some(info);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpV0Label { key, decoder } => {
                    let label = decoder.end().map_err(OutputDecodeError::SpV0Label)?;
                    if self.sp_v0_label.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.sp_v0_label = Some(label.0);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingProprietary { key, decoder } => {
                    let value = decoder.end().map_err(OutputDecodeError::ProprietaryValue)?;
                    let pk = ProprietaryKey::try_from(key.clone()).map_err(|_| {
                        OutputDecodeError::KeyDecode(KeyDecodeError::InvalidProprietaryKey)
                    })?;
                    match self.proprietaries.entry(pk) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(Proprietary(value));
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(OutputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingUnknown { key, decoder } => {
                    let value = decoder.end().map_err(OutputDecodeError::UnknownValue)?;
                    if self.unknowns.contains_key(&key) {
                        return Err(OutputDecodeError::DuplicateKey(key.into_key()));
                    }
                    self.unknowns.insert(key, Unknown(value));
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::Done(output) => {
                    self.stage = DecoderStage::Done(output);
                    return Ok(DecoderStatus::Ready);
                }
                DecoderStage::Errored => unreachable!(),
                DecoderStage::DecodingSeparator => unreachable!(),
            }
        }
    }

    fn end(self) -> Result<Output, Self::Error> {
        match self.stage {
            DecoderStage::Done(output) => Ok(output),
            _ => Err(OutputDecodeError::EarlyEnd),
        }
    }

    fn read_limit(&self) -> usize {
        match &self.stage {
            DecoderStage::DecodingSeparator => 1,
            DecoderStage::DecodingKey(d) => d.read_limit(),
            DecoderStage::DecodingAmount { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingTapInternalKey { decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            DecoderStage::DecodingSpV0Info { decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            DecoderStage::DecodingSpV0Label { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingScript { decoder, .. }
            | DecoderStage::DecodingRedeemScript { decoder, .. }
            | DecoderStage::DecodingWitnessScript { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingBip32Derivation { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingTapTree { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingTapBip32Derivation { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingProprietary { decoder, .. }
            | DecoderStage::DecodingUnknown { decoder, .. } => decoder.read_limit(),
            DecoderStage::Done(_) | DecoderStage::Errored => 0,
        }
    }
}

/// Decodes a sequence of output maps, one per output.
pub(crate) type OutputsDecoder = ExactVecDecoderWith<OutputDecoder>;

/// State of the output map encoder, one key-value pair per variant.
enum EncoderState<'e> {
    Amount(AmountPair<'e>),
    Script(ScriptPair<'e>),
    RedeemScript(ScriptPair<'e>),
    WitnessScript(ScriptPair<'e>),
    Bip32Derivations(IterEncoder<OutBip32DerivationIter<'e>>),
    TapInternalKey(TapInternalKeyPair<'e>),
    TapTree(TapTreePair<'e>),
    TapKeyOrigins(IterEncoder<OutTapKeyOriginIter<'e>>),
    #[cfg(feature = "silent-payments")]
    SpV0Info(SpV0InfoPair<'e>),
    #[cfg(feature = "silent-payments")]
    SpV0Label(SpV0LabelPair<'e>),
    Proprietaries(IterEncoder<ProprietaryKeyValueIter<'e>>),
    Unknowns(IterEncoder<UnknownKeyValueIter<'e, OutputUnknownKey>>),
    Separator(SeparatorEncoder),
}

/// Encoder for a PSBT output map.
///
/// Walks the map's fields in canonical order without materializing raw `Pair` buffers.
pub struct OutputMapEncoder<'e> {
    output: &'e Output,
    state: EncoderState<'e>,
}

impl<'e> OutputMapEncoder<'e> {
    fn new(output: &'e Output) -> Self {
        let state = EncoderState::Amount(KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_OUT_AMOUNT),
            output.amount.psbt_encoder(),
        ));
        Self { output, state }
    }

    /// Constructs the next state in field order after the current one, if any.
    fn next_state(&self) -> Option<EncoderState<'e>> {
        match &self.state {
            EncoderState::Amount(_) => self.script_state(),
            EncoderState::Script(_) => self.redeem_script_state(),
            EncoderState::RedeemScript(_) => self.witness_script_state(),
            EncoderState::WitnessScript(_) => Some(self.bip32_derivations_state()),
            EncoderState::Bip32Derivations(_) => self.tap_internal_key_state(),
            EncoderState::TapInternalKey(_) => self.tap_tree_state(),
            EncoderState::TapTree(_) => Some(self.tap_key_origins_state()),
            EncoderState::TapKeyOrigins(_) => self.after_tap_key_origins(),
            #[cfg(feature = "silent-payments")]
            EncoderState::SpV0Info(_) => self.sp_v0_label_state(),
            #[cfg(feature = "silent-payments")]
            EncoderState::SpV0Label(_) => Some(self.proprietaries_state()),
            EncoderState::Proprietaries(_) => Some(self.unknowns_state()),
            EncoderState::Unknowns(_) => Some(EncoderState::Separator(SeparatorEncoder::new())),
            EncoderState::Separator(_) => None,
        }
    }

    /// The first state after `tap_key_origins`, cfg-gated on silent payments.
    fn after_tap_key_origins(&self) -> Option<EncoderState<'e>> {
        #[cfg(feature = "silent-payments")]
        {
            self.sp_v0_info_state()
        }
        #[cfg(not(feature = "silent-payments"))]
        {
            Some(self.proprietaries_state())
        }
    }

    fn script_state(&self) -> Option<EncoderState<'e>> {
        // BIP-375 represents an underived silent payment output by omitting the script, so
        // encoding one has to leave the field out rather than write it empty.
        #[cfg(feature = "silent-payments")]
        let omit_script = self.output.sp_v0_info.is_some() && self.output.script_pubkey.is_empty();
        #[cfg(not(feature = "silent-payments"))]
        let omit_script = false;

        if omit_script {
            return self.redeem_script_state();
        }
        Some(EncoderState::Script(KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_OUT_SCRIPT),
            self.output.script_pubkey.psbt_encoder(),
        )))
    }

    fn redeem_script_state(&self) -> Option<EncoderState<'e>> {
        match &self.output.redeem_script {
            Some(script) => Some(EncoderState::RedeemScript(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_REDEEM_SCRIPT),
                script.psbt_encoder(),
            ))),
            None => self.witness_script_state(),
        }
    }

    fn witness_script_state(&self) -> Option<EncoderState<'e>> {
        match &self.output.witness_script {
            Some(script) => Some(EncoderState::WitnessScript(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_WITNESS_SCRIPT),
                script.psbt_encoder(),
            ))),
            None => Some(self.bip32_derivations_state()),
        }
    }

    fn bip32_derivations_state(&self) -> EncoderState<'e> {
        EncoderState::Bip32Derivations(IterEncoder::new(OutBip32DerivationIter::new(
            self.output.bip32_derivations.iter(),
        )))
    }

    fn tap_internal_key_state(&self) -> Option<EncoderState<'e>> {
        match &self.output.tap_internal_key {
            Some(key) => Some(EncoderState::TapInternalKey(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_TAP_INTERNAL_KEY),
                key.psbt_encoder(),
            ))),
            None => self.tap_tree_state(),
        }
    }

    fn tap_tree_state(&self) -> Option<EncoderState<'e>> {
        match &self.output.tap_tree {
            Some(tree) => Some(EncoderState::TapTree(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_TAP_TREE),
                tree.psbt_encoder(),
            ))),
            None => Some(self.tap_key_origins_state()),
        }
    }

    fn tap_key_origins_state(&self) -> EncoderState<'e> {
        EncoderState::TapKeyOrigins(IterEncoder::new(OutTapKeyOriginIter::new(
            self.output.tap_key_origins.iter(),
        )))
    }

    #[cfg(feature = "silent-payments")]
    fn sp_v0_info_state(&self) -> Option<EncoderState<'e>> {
        match &self.output.sp_v0_info {
            Some(info) => Some(EncoderState::SpV0Info(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_SP_V0_INFO),
                info.psbt_encoder(),
            ))),
            None => self.sp_v0_label_state(),
        }
    }

    #[cfg(feature = "silent-payments")]
    fn sp_v0_label_state(&self) -> Option<EncoderState<'e>> {
        use bitcoin_consensus_encoding::ArrayEncoder;

        match &self.output.sp_v0_label {
            Some(label) => Some(EncoderState::SpV0Label(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_SP_V0_LABEL),
                ArrayEncoder::without_length_prefix(label.to_le_bytes()),
            ))),
            None => Some(self.proprietaries_state()),
        }
    }

    fn proprietaries_state(&self) -> EncoderState<'e> {
        EncoderState::Proprietaries(IterEncoder::new(ProprietaryKeyValueIter(
            self.output.proprietaries.iter(),
        )))
    }

    fn unknowns_state(&self) -> EncoderState<'e> {
        EncoderState::Unknowns(IterEncoder::new(UnknownKeyValueIter::new(&self.output.unknowns)))
    }
}

impl Encoder for OutputMapEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        match &self.state {
            EncoderState::Amount(e) => e.current_chunk(),
            EncoderState::Script(e) => e.current_chunk(),
            EncoderState::RedeemScript(e) => e.current_chunk(),
            EncoderState::WitnessScript(e) => e.current_chunk(),
            EncoderState::Bip32Derivations(e) => e.current_chunk(),
            EncoderState::TapInternalKey(e) => e.current_chunk(),
            EncoderState::TapTree(e) => e.current_chunk(),
            EncoderState::TapKeyOrigins(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            EncoderState::SpV0Info(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            EncoderState::SpV0Label(e) => e.current_chunk(),
            EncoderState::Proprietaries(e) => e.current_chunk(),
            EncoderState::Unknowns(e) => e.current_chunk(),
            EncoderState::Separator(e) => e.current_chunk(),
        }
    }

    fn advance(&mut self) -> EncoderStatus {
        let finished = match &mut self.state {
            EncoderState::Amount(e) => e.advance().has_finished(),
            EncoderState::Script(e) => e.advance().has_finished(),
            EncoderState::RedeemScript(e) => e.advance().has_finished(),
            EncoderState::WitnessScript(e) => e.advance().has_finished(),
            EncoderState::Bip32Derivations(e) => e.advance().has_finished(),
            EncoderState::TapInternalKey(e) => e.advance().has_finished(),
            EncoderState::TapTree(e) => e.advance().has_finished(),
            EncoderState::TapKeyOrigins(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            EncoderState::SpV0Info(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            EncoderState::SpV0Label(e) => e.advance().has_finished(),
            EncoderState::Proprietaries(e) => e.advance().has_finished(),
            EncoderState::Unknowns(e) => e.advance().has_finished(),
            EncoderState::Separator(e) => e.advance().has_finished(),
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

impl PsbtEncode for Output {
    type Encoder<'e> = OutputMapEncoder<'e>;

    fn psbt_encoder(&self) -> Self::Encoder<'_> {
        // `<output-map> := <keypair>* 0x00`
        OutputMapEncoder::new(self)
    }
}

/// Enables building an [`Output`] using the standard builder pattern.
// This is only provided for uniformity with the `InputBuilder`.
pub struct OutputBuilder(Output);

impl OutputBuilder {
    /// Creates a new builder that can be used to build an [`Output`] around `utxo`.
    pub fn new(utxo: TxOut) -> Self { Self(Output::new(utxo)) }

    /// Build the [`Output`].
    pub fn build(self) -> Output { self.0 }
}

/// An error while checking an [`Output`] against the BIP-370 and BIP-375 output rules.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationError {
    /// Output has a `sp_v0_label` without a `sp_v0_info`.
    #[cfg(feature = "silent-payments")]
    SpLabelWithoutInfo,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "silent-payments")]
            Self::SpLabelWithoutInfo => write!(f, "output has a sp_v0_label without a sp_v0_info"),
            #[allow(unreachable_patterns)]
            _ => write!(f, "output validation error"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ValidationError {}

/// Error combining two output maps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CombineError {
    /// The amounts are not the same.
    AmountMismatch {
        /// Attempted to combine a PSBT with `this` previous txid.
        this: Amount,
        /// Into a PSBT with `that` previous txid.
        that: Amount,
    },
    /// The script_pubkeys are not the same.
    ScriptPubkeyMismatch {
        /// Attempted to combine a PSBT with `this` script_pubkey.
        this: ScriptBuf,
        /// Into a PSBT with `that` script_pubkey.
        that: ScriptBuf,
    },
    /// An output failed validation.
    OutputValidation(ValidationError),
    /// The silent payment recipient info values are not the same.
    #[cfg(feature = "silent-payments")]
    SpV0InfoMismatch,
}

impl fmt::Display for CombineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputValidation(ref e) => write_err!(f, "output validation failed"; e),
            Self::AmountMismatch { ref this, ref that } => {
                write!(f, "combine two PSBTs with different amounts: {} {}", this, that)
            }
            Self::ScriptPubkeyMismatch { ref this, ref that } => {
                write!(f, "combine two PSBTs with different script_pubkeys: {:x} {:x}", this, that)
            }
            #[cfg(feature = "silent-payments")]
            Self::SpV0InfoMismatch => {
                write!(f, "combine two PSBTs with different silent payment recipient info")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CombineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::OutputValidation(ref e) => Some(e),
            Self::AmountMismatch { .. } | Self::ScriptPubkeyMismatch { .. } => None,
            #[cfg(feature = "silent-payments")]
            Self::SpV0InfoMismatch { .. } => None,
        }
    }
}

/// Encoder for the tap-script-tree key-value pair (PSBT_OUT_TAP_TREE).
pub(crate) type TapTreePair<'e> = KeyValueEncoder<CompactSizeEncoder, TapTreeEncoder<'e>>;
/// Encoder for the amount key-value pair (PSBT_OUT_AMOUNT).
pub(crate) type AmountPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <Amount as PsbtEncode>::Encoder<'e>>;
#[cfg(feature = "silent-payments")]
/// Encoder for the silent-payments v0 key-value pair (PSBT_OUT_SP_V0_INFO).
pub(crate) type SpV0InfoPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <SpV0Info as PsbtEncode>::Encoder<'e>>;
#[cfg(feature = "silent-payments")]
/// Encoder for the silent-payments v0 label key-value pair (PSBT_OUT_SP_V0_LABEL).
pub(crate) type SpV0LabelPair<'e> = KeyValueEncoder<CompactSizeEncoder, ArrayEncoder<4>>;
/// Iterator yielding bip-32 derivation entries (PSBT_OUT_BIP32_DERIVATION).
pub(crate) type OutBip32DerivationIter<'e> =
    KeyValueIter<btree_map::Iter<'e, PublicKey, KeySource>, PSBT_OUT_BIP32_DERIVATION>;
/// Iterator yielding tap-key-origin entries (PSBT_OUT_TAP_BIP32_DERIVATION).
pub(crate) type OutTapKeyOriginIter<'e> = KeyValueIter<
    btree_map::Iter<'e, XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
    PSBT_OUT_TAP_BIP32_DERIVATION,
>;

#[cfg(test)]
#[cfg(feature = "std")]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::encode_to_vec;
    use crate::map::ProprietaryType;

    fn tx_out() -> TxOut {
        // Arbitrary script, may not even be a valid scriptPubkey.
        let script = ScriptBuf::from_hex("76a914162c5ea71c0b23f5b9022ef047c4a86470a5b07088ac")
            .expect("failed to parse script form hex");
        let value = Amount::from_sat(123_456_789);
        TxOut { value, script_pubkey: script }
    }

    #[test]
    fn encode_roundtrip() {
        let output = Output::new(tx_out());

        let ser = encode_to_vec(&output);

        let decoded = crate::encoding::decode_from_slice::<Output>(&ser).expect("failed to decode");

        assert_eq!(decoded, output);
    }

    #[test]
    fn encode_nonempty() {
        let output = Output::new(tx_out());
        let bytes = crate::encoding::encode_to_vec(&output);
        assert!(!bytes.is_empty());
        assert!(bytes.len() > 1, "map must have at least one keypair before separator");
        assert_eq!(
            bytes.last(),
            Some(&crate::consts::PSBT_SEPARATOR),
            "output map must end with separator"
        );
    }

    #[test]
    fn read_limit_lifecycle() {
        let output = Output::new(tx_out());
        let bytes = crate::encoding::encode_to_vec(&output);

        let mut decoder = OutputDecoder::default();
        assert_eq!(decoder.read_limit(), 1, "fresh decoder should request bytes");

        let mut remaining = &bytes[..];
        assert!(decoder.push_bytes(&mut remaining).unwrap().is_ready());
        assert_eq!(decoder.read_limit(), 0, "completed decoder should request no bytes");
    }

    #[test]
    fn end_before_complete_is_error() {
        let decoder = OutputDecoder::default();
        let result = decoder.end();
        assert!(matches!(result, Err(OutputDecodeError::EarlyEnd)));
    }

    #[cfg(feature = "silent-payments")]
    #[test]
    fn silent_payment_output_script_pair() {
        // A decoded Output cannot tell a missing PSBT_OUT_SCRIPT from an empty one, so
        // inspect the encoded key-value pairs directly.
        fn has_script_pair(output: &Output) -> bool {
            use crate::map::error::KeyDecodeError;

            let encoded = encode_to_vec(output);
            let mut slice = &encoded[..];

            loop {
                // Decode key.
                let mut key_decoder = crate::KeyDecoder::default();
                key_decoder.push_bytes(&mut slice).expect("key push_bytes failed");
                let key = match key_decoder.end() {
                    Err(KeyDecodeError::Empty) => return false,
                    Err(e) => panic!("key decode failed: {:?}", e),
                    Ok(key) => key,
                };

                if key.type_value == PSBT_OUT_SCRIPT {
                    return true;
                }
            }
        }

        let ordinary = Output::new(tx_out());
        assert!(has_script_pair(&ordinary));

        let mut derived_sp = ordinary;
        derived_sp.sp_v0_info = Some(sp_v0_info(1));
        assert!(has_script_pair(&derived_sp));

        let mut underived_sp = derived_sp;
        underived_sp.script_pubkey = ScriptBuf::new();
        assert!(!has_script_pair(&underived_sp));
    }

    #[test]
    fn roundtrip_encoding() {
        use bitcoin::bip32::{DerivationPath, Fingerprint};
        use bitcoin::hashes::Hash as _;
        use bitcoin::secp256k1;
        use bitcoin::taproot::TaprootBuilder;

        let secp = secp256k1::Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[4u8; 32]).unwrap();
        let secp_pk = sk.public_key(&secp);
        let pk = PublicKey::new(secp_pk);
        let (xonly, _parity) = secp_pk.x_only_public_key();

        let mut output = Output::new(TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x76, 0xa9, 0x14]),
        });

        output.redeem_script = Some(ScriptBuf::from_bytes(vec![0x51]));
        output.witness_script = Some(ScriptBuf::from_bytes(vec![0x52]));

        let ks: KeySource = (Fingerprint::from([6u8; 4]), DerivationPath::default());
        output.bip32_derivations.insert(pk, ks.clone());

        output.proprietaries.insert(
            ProprietaryKey::<ProprietaryType> {
                prefix: vec![0xde, 0xad],
                subtype: 42,
                key: vec![0xbe, 0xef],
            },
            Proprietary(vec![0x01, 0x02]),
        );

        output.tap_internal_key = Some(xonly);

        let mut builder = TaprootBuilder::new();
        builder = builder.add_leaf(0, ScriptBuf::from_bytes(vec![0x51])).unwrap();
        output.tap_tree = Some(TapTree::try_from(builder).unwrap());

        let leaf = TapLeafHash::from_byte_array([12u8; 32]);
        output.tap_key_origins.insert(xonly, (vec![leaf], ks));

        let encoded = crate::encoding::encode_to_vec(&output);
        let decoded = crate::encoding::decode_from_slice::<Output>(&encoded)
            .expect("roundtrip decode failed");
        assert_eq!(decoded, output);
    }

    /// A silent payment info whose keys are 0x02 followed by `x` repeated, valid for 1 and 2.
    #[cfg(feature = "silent-payments")]
    fn sp_v0_info(x: u8) -> SpV0Info {
        let mut bytes = [x; 33];
        bytes[0] = 0x02;
        let key =
            bitcoin::CompressedPublicKey::from_slice(&bytes).expect("valid compressed public key");
        SpV0Info::new(key, key)
    }

    #[cfg(feature = "silent-payments")]
    #[test]
    fn roundtrip_silent_payment_encoding() {
        let mut output = Output::new(tx_out());
        output.sp_v0_info = Some(sp_v0_info(1));
        output.sp_v0_label = Some(0x1234_5678);

        let encoded = crate::encoding::encode_to_vec(&output);
        let decoded = crate::encoding::decode_from_slice::<Output>(&encoded)
            .expect("roundtrip decode failed");
        assert_eq!(decoded, output);
    }

    #[cfg(feature = "silent-payments")]
    #[test]
    fn combine_rejects_different_silent_payment_recipients() {
        // BIP-375: an unresolved silent-payment output has an empty script, so the
        // recipient keys are what identifies it; different keys must not combine.
        let unresolved =
            TxOut { value: Amount::from_sat(100_000), script_pubkey: ScriptBuf::new() };

        let mut first = Output::new(unresolved.clone());
        first.sp_v0_info = Some(sp_v0_info(1));
        let mut second = Output::new(unresolved);
        second.sp_v0_info = Some(sp_v0_info(2));

        assert_eq!(first.clone().combine(second.clone()), Err(CombineError::SpV0InfoMismatch));
        assert_eq!(
            second.combine(first),
            Err(CombineError::SpV0InfoMismatch),
            "rejection must not depend on argument order"
        );
    }

    #[cfg(feature = "silent-payments")]
    #[test]
    fn combine_accepts_same_silent_payment_recipient() {
        let unresolved =
            TxOut { value: Amount::from_sat(100_000), script_pubkey: ScriptBuf::new() };

        let mut first = Output::new(unresolved.clone());
        first.sp_v0_info = Some(sp_v0_info(1));
        let mut second = Output::new(unresolved);
        second.sp_v0_info = Some(sp_v0_info(1));

        assert!(first.combine(second).is_ok(), "same recipient must combine");
    }

    #[test]
    fn key_data_validation() {
        #[cfg(not(feature = "silent-payments"))]
        let cases: &[(u64, bool)] = &[
            (PSBT_OUT_AMOUNT, true),
            (PSBT_OUT_SCRIPT, true),
            (PSBT_OUT_REDEEM_SCRIPT, true),
            (PSBT_OUT_WITNESS_SCRIPT, true),
            (PSBT_OUT_TAP_INTERNAL_KEY, true),
            (PSBT_OUT_TAP_TREE, true),
            (PSBT_OUT_PROPRIETARY, false),
        ];
        #[cfg(feature = "silent-payments")]
        let cases: &[(u64, bool)] = &[
            (PSBT_OUT_AMOUNT, true),
            (PSBT_OUT_SCRIPT, true),
            (PSBT_OUT_REDEEM_SCRIPT, true),
            (PSBT_OUT_WITNESS_SCRIPT, true),
            (PSBT_OUT_TAP_INTERNAL_KEY, true),
            (PSBT_OUT_TAP_TREE, true),
            (PSBT_OUT_SP_V0_INFO, true),
            (PSBT_OUT_SP_V0_LABEL, true),
            (PSBT_OUT_PROPRIETARY, false),
        ];
        for &(type_value, is_unkeyed) in cases {
            let key = Key { type_value, key: alloc::vec![0x42] };
            if is_unkeyed {
                assert!(
                    matches!(
                        DecoderStage::from_key(key).unwrap_err(),
                        OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(_))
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

    #[test]
    fn output_builder_roundtrip() {
        let txout = tx_out();
        let output = OutputBuilder::new(txout.clone()).build();
        assert_eq!(output.amount, txout.value);
        assert_eq!(output.script_pubkey, txout.script_pubkey);
    }
}
