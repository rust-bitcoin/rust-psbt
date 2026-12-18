// SPDX-License-Identifier: CC0-1.0

//! PSBT v0 output map encoder and decoder.
//!
//! v0 outputs omit `amount` and `script_pubkey`, those come from the unsigned transaction.

use alloc::collections::{btree_map, BTreeMap};
use alloc::vec::Vec;

use bitcoin::bip32::KeySource;
use bitcoin::key::{PublicKey, XOnlyPublicKey};
use bitcoin::taproot::{TapLeafHash, TapTree};
use bitcoin::{Amount, ScriptBuf};
use bitcoin_consensus_encoding::{
    ByteVecDecoder, CompactSizeEncoder, Decode, Decoder, DecoderStatus, Encoder, EncoderStatus,
    ExactVecDecoderWith, IterEncoder,
};

use super::super::output::{
    OutBip32DerivationIter, OutTapKeyOriginIter, OutputKeyType, OutputUnknownKey, TapTreePair,
};
#[cfg(feature = "silent-payments")]
use super::super::output::{SpV0InfoPair, SpV0LabelPair};
use super::super::{
    Key, KeyDecoder, Proprietary, ProprietaryKey, ProprietaryKeyValueIter, ScriptPair,
    SeparatorEncoder, TapInternalKeyPair, Unknown, UnknownKeyValueIter,
};
#[cfg(all(test, feature = "silent-payments"))]
use crate::consts::PSBT_OUT_SP_V0_INFO;
#[cfg(feature = "silent-payments")]
use crate::consts::PSBT_OUT_SP_V0_LABEL;
// Re-exported for tests; from_key uses OutputKeyType enum.
#[cfg(test)]
use crate::consts::{PSBT_OUT_AMOUNT, PSBT_OUT_PROPRIETARY, PSBT_OUT_SCRIPT};
use crate::consts::{
    PSBT_OUT_REDEEM_SCRIPT, PSBT_OUT_TAP_INTERNAL_KEY, PSBT_OUT_TAP_TREE, PSBT_OUT_WITNESS_SCRIPT,
    PSBT_SEPARATOR,
};
use crate::encoding::codecs::key_source::KeySourceDecoder;
use crate::encoding::codecs::TapTreeDecoder;
use crate::encoding::PsbtEncode;
use crate::map::error::{KeyDecodeError, OutputDecodeError};
use crate::map::framing::{KeyValueEncoder, ValueDecoder};
use crate::output::Output;
#[cfg(feature = "silent-payments")]
use crate::silent_payments::{SpV0Info, SpV0Label};
use crate::tap_key_origin::TapKeyOriginDecoder;

pub struct OutputMapEncoder<'e> {
    output: &'e Output,
    state: State<'e>,
}

enum State<'e> {
    RedeemScript(ScriptPair<'e>),
    WitnessScript(ScriptPair<'e>),
    Bip32Derivations(IterEncoder<OutBip32DerivationIter<'e>>),
    TapInternalKey(TapInternalKeyPair<'e>),
    TapTree(TapTreePair<'e>),
    TapKeyOrigins(IterEncoder<OutTapKeyOriginIter<'e>>),
    Proprietaries(IterEncoder<ProprietaryKeyValueIter<'e>>),
    Unknowns(IterEncoder<UnknownKeyValueIter<'e, OutputUnknownKey>>),
    #[cfg(feature = "silent-payments")]
    SpV0Info(SpV0InfoPair<'e>),
    #[cfg(feature = "silent-payments")]
    SpV0Label(SpV0LabelPair<'e>),
    Separator(SeparatorEncoder),
    Done,
}

impl<'e> OutputMapEncoder<'e> {
    pub(crate) fn new(output: &'e Output) -> Self {
        Self { output, state: Self::redeem_script_or_next(output) }
    }

    fn next_state(&self) -> State<'e> {
        match &self.state {
            State::RedeemScript(_) => Self::witness_script_or_next(self.output),
            State::WitnessScript(_) => Self::bip32_or_next(self.output),
            State::Bip32Derivations(_) => Self::tap_internal_key_or_next(self.output),
            State::TapInternalKey(_) => Self::tap_tree_or_next(self.output),
            State::TapTree(_) => Self::tap_key_origins_or_next(self.output),
            State::TapKeyOrigins(_) => Self::proprietaries_or_next(self.output),
            State::Proprietaries(_) => Self::unknowns_or_next(self.output),
            State::Unknowns(_) => Self::sp_v0_info_or_next(self.output),
            #[cfg(feature = "silent-payments")]
            State::SpV0Info(_) => Self::sp_v0_label_or_next(self.output),
            #[cfg(feature = "silent-payments")]
            State::SpV0Label(_) => State::Separator(SeparatorEncoder::new()),
            State::Separator(_) => State::Done,
            State::Done => State::Done,
        }
    }

    fn redeem_script_or_next(output: &'e Output) -> State<'e> {
        if let Some(rs) = &output.redeem_script {
            State::RedeemScript(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_REDEEM_SCRIPT),
                rs.psbt_encoder(),
            ))
        } else {
            Self::witness_script_or_next(output)
        }
    }

    fn witness_script_or_next(output: &'e Output) -> State<'e> {
        if let Some(ws) = &output.witness_script {
            State::WitnessScript(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_WITNESS_SCRIPT),
                ws.psbt_encoder(),
            ))
        } else {
            Self::bip32_or_next(output)
        }
    }

    fn bip32_or_next(o: &'e Output) -> State<'e> {
        if !o.bip32_derivations.is_empty() {
            State::Bip32Derivations(IterEncoder::new(OutBip32DerivationIter::new(
                o.bip32_derivations.iter(),
            )))
        } else {
            Self::tap_internal_key_or_next(o)
        }
    }

    fn tap_internal_key_or_next(o: &'e Output) -> State<'e> {
        if let Some(key) = o.tap_internal_key {
            State::TapInternalKey(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_TAP_INTERNAL_KEY),
                key.psbt_encoder(),
            ))
        } else {
            Self::tap_tree_or_next(o)
        }
    }

    fn tap_tree_or_next(o: &'e Output) -> State<'e> {
        if let Some(tree) = &o.tap_tree {
            State::TapTree(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_TAP_TREE),
                tree.psbt_encoder(),
            ))
        } else {
            Self::tap_key_origins_or_next(o)
        }
    }

    fn tap_key_origins_or_next(o: &'e Output) -> State<'e> {
        if !o.tap_key_origins.is_empty() {
            State::TapKeyOrigins(IterEncoder::new(OutTapKeyOriginIter::new(
                o.tap_key_origins.iter(),
            )))
        } else {
            Self::proprietaries_or_next(o)
        }
    }

    fn proprietaries_or_next(o: &'e Output) -> State<'e> {
        if !o.proprietaries.is_empty() {
            State::Proprietaries(IterEncoder::new(ProprietaryKeyValueIter(o.proprietaries.iter())))
        } else {
            Self::unknowns_or_next(o)
        }
    }

    fn unknowns_or_next(o: &'e Output) -> State<'e> {
        if !o.unknowns.is_empty() {
            return State::Unknowns(IterEncoder::new(UnknownKeyValueIter::new(&o.unknowns)));
        }
        Self::sp_v0_info_or_next(o)
    }

    fn sp_v0_info_or_next(_o: &'e Output) -> State<'e> {
        #[cfg(feature = "silent-payments")]
        {
            use crate::consts::PSBT_OUT_SP_V0_INFO;
            if let Some(ref info) = _o.sp_v0_info {
                return State::SpV0Info(KeyValueEncoder::from_sized_kv(
                    CompactSizeEncoder::new_u64(PSBT_OUT_SP_V0_INFO),
                    info.psbt_encoder(),
                ));
            }
            Self::sp_v0_label_or_next(_o)
        }
        #[cfg(not(feature = "silent-payments"))]
        State::Separator(SeparatorEncoder::new())
    }

    #[cfg(feature = "silent-payments")]
    fn sp_v0_label_or_next(o: &'e Output) -> State<'e> {
        use bitcoin_consensus_encoding::ArrayEncoder;

        if let Some(label) = o.sp_v0_label {
            return State::SpV0Label(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_OUT_SP_V0_LABEL),
                ArrayEncoder::without_length_prefix(label.to_le_bytes()),
            ));
        }
        State::Separator(SeparatorEncoder::new())
    }
}

impl Encoder for OutputMapEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        match &self.state {
            State::RedeemScript(e) => e.current_chunk(),
            State::WitnessScript(e) => e.current_chunk(),
            State::Bip32Derivations(e) => e.current_chunk(),
            State::TapInternalKey(e) => e.current_chunk(),
            State::TapTree(e) => e.current_chunk(),
            State::TapKeyOrigins(e) => e.current_chunk(),
            State::Proprietaries(e) => e.current_chunk(),
            State::Unknowns(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            State::SpV0Info(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            State::SpV0Label(e) => e.current_chunk(),
            State::Separator(e) => e.current_chunk(),
            State::Done => &[],
        }
    }

    fn advance(&mut self) -> EncoderStatus {
        let state_finished = match &mut self.state {
            State::RedeemScript(e) => e.advance().has_finished(),
            State::WitnessScript(e) => e.advance().has_finished(),
            State::Bip32Derivations(e) => e.advance().has_finished(),
            State::TapInternalKey(e) => e.advance().has_finished(),
            State::TapTree(e) => e.advance().has_finished(),
            State::TapKeyOrigins(e) => e.advance().has_finished(),
            State::Proprietaries(e) => e.advance().has_finished(),
            State::Unknowns(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            State::SpV0Info(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            State::SpV0Label(e) => e.advance().has_finished(),
            State::Separator(e) => e.advance().has_finished(),
            State::Done => return EncoderStatus::Finished,
        };

        if state_finished {
            self.state = self.next_state();
            if matches!(&self.state, State::Done) {
                return EncoderStatus::Finished;
            }
        }

        EncoderStatus::HasMore
    }
}

/// Iterator that wraps each [`Output`](crate::Output) in an
/// [`OutputMapEncoder`].
pub(crate) struct Outputs<'e> {
    iter: core::slice::Iter<'e, crate::Output>,
}

impl<'e> Iterator for Outputs<'e> {
    type Item = OutputMapEncoder<'e>;

    fn next(&mut self) -> Option<Self::Item> { self.iter.next().map(OutputMapEncoder::new) }
}

impl<'e> From<core::slice::Iter<'e, crate::Output>> for Outputs<'e> {
    fn from(iter: core::slice::Iter<'e, crate::Output>) -> Self { Self { iter } }
}

/// Internal stages of the v0 output map decoder.
#[derive(Debug, Default)]
#[allow(clippy::large_enum_variant)]
enum OutputStage {
    #[default]
    DecodingSeparator,
    DecodingKey(KeyDecoder),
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
    DecodingProprietary {
        key: Key,
        decoder: ByteVecDecoder,
    },
    DecodingUnknown {
        key: OutputUnknownKey,
        decoder: ByteVecDecoder,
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
    Done(OutputV0),
    Errored,
}

impl OutputStage {
    fn from_key(key: Key) -> Result<Self, OutputDecodeError> {
        match OutputKeyType::from_u64(key.type_value) {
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
            Some(OutputKeyType::Proprietary) =>
                Ok(Self::DecodingProprietary { key, decoder: ByteVecDecoder::new() }),
            Some(OutputKeyType::Bip32Derivation) =>
                Ok(Self::DecodingBip32Derivation { key, decoder: KeySourceDecoder::default() }),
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
            Some(OutputKeyType::Amount) | Some(OutputKeyType::Script) =>
                Err(OutputDecodeError::KeyDecode(KeyDecodeError::ExcludedKey {
                    key_type_value: key.type_value,
                })),
            None => {
                let key =
                    OutputUnknownKey::new(key).map_err(OutputDecodeError::InvalidUnknownKey)?;
                Ok(Self::DecodingUnknown { key, decoder: ByteVecDecoder::new() })
            }
        }
    }
}

/// The portion of an [`Output`](crate::Output) carried by a v0 (BIP-174) output map.
///
/// v0 output maps do not carry `amount` or `script_pubkey`, those come from
/// the unsigned transaction in the global map. This type holds everything the
/// per-output map *can* contain, and is promoted to a full [`Output`](crate::Output)
/// via [`into_output`](Self::into_output).
#[derive(Debug, Clone)]
pub(crate) struct OutputV0 {
    pub(crate) redeem_script: Option<ScriptBuf>,
    pub(crate) witness_script: Option<ScriptBuf>,
    pub(crate) bip32_derivations: BTreeMap<PublicKey, KeySource>,
    pub(crate) tap_internal_key: Option<XOnlyPublicKey>,
    pub(crate) tap_tree: Option<TapTree>,
    pub(crate) tap_key_origins: BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
    #[cfg(feature = "silent-payments")]
    pub(crate) sp_v0_info: Option<SpV0Info>,
    #[cfg(feature = "silent-payments")]
    pub(crate) sp_v0_label: Option<u32>,
    pub(crate) proprietaries: BTreeMap<ProprietaryKey, Proprietary>,
    pub(crate) unknowns: BTreeMap<OutputUnknownKey, Unknown>,
}

impl OutputV0 {
    /// Promote this `OutputV0` into a full [`Output`](crate::Output) by injecting
    /// the `amount` and `script_pubkey` from the unsigned transaction.
    pub(crate) fn into_output(self, amount: Amount, script_pubkey: ScriptBuf) -> Output {
        Output {
            amount,
            script_pubkey,
            redeem_script: self.redeem_script,
            witness_script: self.witness_script,
            bip32_derivations: self.bip32_derivations,
            tap_internal_key: self.tap_internal_key,
            tap_tree: self.tap_tree,
            tap_key_origins: self.tap_key_origins,
            #[cfg(feature = "silent-payments")]
            sp_v0_info: self.sp_v0_info,
            #[cfg(feature = "silent-payments")]
            sp_v0_label: self.sp_v0_label,
            proprietaries: self.proprietaries,
            unknowns: self.unknowns,
        }
    }
}

/// Decoder for a single v0 output map.
///
/// Decodes key-value pairs from the v0 per-output map. The decoded
/// [`OutputV0`] does not include `amount` or `script_pubkey` — those
/// are injected from the unsigned transaction after decoding.
///
/// All fields default to empty/absent, which is always meaningful because the
/// v0 output map never carries unsigned-transaction data.
#[derive(Debug, Default)]
pub(crate) struct OutputMapDecoder {
    stage: OutputStage,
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

impl Decoder for OutputMapDecoder {
    type Output = OutputV0;
    type Error = OutputDecodeError;

    #[allow(clippy::too_many_lines)]
    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<DecoderStatus, Self::Error> {
        if matches!(&self.stage, OutputStage::Done(_)) {
            return Ok(DecoderStatus::Ready);
        }

        loop {
            if matches!(&self.stage, OutputStage::DecodingSeparator) {
                match bytes.split_first() {
                    Some((&PSBT_SEPARATOR, rest)) => {
                        *bytes = rest;
                        let output = OutputV0 {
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
                        self.stage = OutputStage::Done(output);
                        return Ok(DecoderStatus::Ready);
                    }
                    Some((_, _)) => {
                        self.stage = OutputStage::DecodingKey(KeyDecoder::default());
                    }
                    None => return Ok(DecoderStatus::NeedsMore),
                }
            }

            let status = match &mut self.stage {
                OutputStage::DecodingKey(d) =>
                    d.push_bytes(bytes).map_err(OutputDecodeError::KeyDecode)?,
                OutputStage::DecodingRedeemScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::RedeemScript)?,
                OutputStage::DecodingWitnessScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::WitnessScript)?,
                OutputStage::DecodingBip32Derivation { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::Bip32Derivation)?,
                OutputStage::DecodingTapInternalKey { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::TapInternalKey)?,
                OutputStage::DecodingTapTree { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::TapTree)?,
                OutputStage::DecodingTapBip32Derivation { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::TapBip32Derivation)?,
                OutputStage::DecodingProprietary { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::ProprietaryValue)?,
                OutputStage::DecodingUnknown { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::UnknownValue)?,
                #[cfg(feature = "silent-payments")]
                OutputStage::DecodingSpV0Info { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::SpV0Info)?,
                #[cfg(feature = "silent-payments")]
                OutputStage::DecodingSpV0Label { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(OutputDecodeError::SpV0Label)?,
                OutputStage::Done(_) => return Ok(DecoderStatus::Ready),
                OutputStage::DecodingSeparator | OutputStage::Errored => {
                    panic!("push_bytes in unexpected stage")
                }
            };

            if status.needs_more() {
                return Ok(DecoderStatus::NeedsMore);
            }

            let old = core::mem::replace(&mut self.stage, OutputStage::Errored);
            match old {
                OutputStage::DecodingKey(decoder) => {
                    let key = decoder.end().map_err(OutputDecodeError::KeyDecode)?;
                    self.stage = OutputStage::from_key(key)?;
                }
                OutputStage::DecodingRedeemScript { key, decoder } => {
                    let script = decoder.end().map_err(OutputDecodeError::RedeemScript)?;
                    if self.redeem_script.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.redeem_script = Some(script);
                    self.stage = OutputStage::DecodingSeparator;
                }
                OutputStage::DecodingWitnessScript { key, decoder } => {
                    let script = decoder.end().map_err(OutputDecodeError::WitnessScript)?;
                    if self.witness_script.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.witness_script = Some(script);
                    self.stage = OutputStage::DecodingSeparator;
                }
                OutputStage::DecodingBip32Derivation { key, decoder } => {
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
                    self.stage = OutputStage::DecodingSeparator;
                }
                OutputStage::DecodingTapInternalKey { key, decoder } => {
                    let xonly = decoder.end().map_err(OutputDecodeError::TapInternalKey)?;
                    if self.tap_internal_key.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.tap_internal_key = Some(xonly);
                    self.stage = OutputStage::DecodingSeparator;
                }
                OutputStage::DecodingTapTree { key, decoder } => {
                    let tree = decoder.end().map_err(OutputDecodeError::TapTree)?;
                    if self.tap_tree.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.tap_tree = Some(tree);
                    self.stage = OutputStage::DecodingSeparator;
                }
                OutputStage::DecodingTapBip32Derivation { key, decoder } => {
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
                    self.stage = OutputStage::DecodingSeparator;
                }
                OutputStage::DecodingProprietary { key, decoder } => {
                    let value = decoder.end().map_err(OutputDecodeError::ProprietaryValue)?;
                    let prop_key: ProprietaryKey =
                        core::convert::TryInto::try_into(key).map_err(|_| {
                            OutputDecodeError::KeyDecode(KeyDecodeError::InvalidProprietaryKey)
                        })?;
                    if self.proprietaries.contains_key(&prop_key) {
                        return Err(OutputDecodeError::DuplicateKey(prop_key.to_key()));
                    }
                    self.proprietaries.insert(prop_key, Proprietary(value));
                    self.stage = OutputStage::DecodingSeparator;
                }
                OutputStage::DecodingUnknown { key, decoder } => {
                    let value = decoder.end().map_err(OutputDecodeError::UnknownValue)?;
                    if self.unknowns.contains_key(&key) {
                        return Err(OutputDecodeError::DuplicateKey(key.into_key()));
                    }
                    self.unknowns.insert(key, Unknown(value));
                    self.stage = OutputStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                OutputStage::DecodingSpV0Info { key, decoder } => {
                    let info = decoder.end().map_err(OutputDecodeError::SpV0Info)?;
                    if self.sp_v0_info.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.sp_v0_info = Some(info);
                    self.stage = OutputStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                OutputStage::DecodingSpV0Label { key, decoder } => {
                    let label = decoder.end().map_err(OutputDecodeError::SpV0Label)?;
                    if self.sp_v0_label.is_some() {
                        return Err(OutputDecodeError::DuplicateKey(key));
                    }
                    self.sp_v0_label = Some(label.0);
                    self.stage = OutputStage::DecodingSeparator;
                }
                OutputStage::Done(_) => return Ok(DecoderStatus::Ready),
                OutputStage::DecodingSeparator | OutputStage::Errored => unreachable!(),
            }
        }
    }

    fn read_limit(&self) -> usize {
        match &self.stage {
            OutputStage::DecodingKey(d) => d.read_limit(),
            OutputStage::DecodingTapInternalKey { ref decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            OutputStage::DecodingSpV0Info { ref decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            OutputStage::DecodingSpV0Label { ref decoder, .. } => decoder.read_limit(),
            OutputStage::DecodingRedeemScript { ref decoder, .. }
            | OutputStage::DecodingWitnessScript { ref decoder, .. } => decoder.read_limit(),
            OutputStage::DecodingBip32Derivation { ref decoder, .. } => decoder.read_limit(),
            OutputStage::DecodingTapTree { ref decoder, .. } => decoder.read_limit(),
            OutputStage::DecodingTapBip32Derivation { ref decoder, .. } => decoder.read_limit(),
            OutputStage::DecodingProprietary { ref decoder, .. }
            | OutputStage::DecodingUnknown { ref decoder, .. } => decoder.read_limit(),
            OutputStage::Done(_) | OutputStage::Errored => 0,
            OutputStage::DecodingSeparator => 1,
        }
    }

    fn end(self) -> Result<OutputV0, Self::Error> {
        match self.stage {
            OutputStage::Done(output) => Ok(output),
            _ => Err(OutputDecodeError::EarlyEnd),
        }
    }
}

pub(crate) type OutputsDecoder = ExactVecDecoderWith<OutputMapDecoder>;

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn v0_rejects_v2_only_output_keys() {
        for &type_value in &[PSBT_OUT_AMOUNT, PSBT_OUT_SCRIPT] {
            let key = Key { type_value, key: vec![] };
            let err = OutputStage::from_key(key).unwrap_err();
            assert!(
                matches!(err, OutputDecodeError::KeyDecode(KeyDecodeError::ExcludedKey { .. })),
                "type {type_value:#04x} should be rejected with ExcludedKey, got {err:?}"
            );
        }
    }

    #[test]
    fn key_data_validation() {
        #[cfg(not(feature = "silent-payments"))]
        let cases: &[(u64, bool)] = &[
            (PSBT_OUT_REDEEM_SCRIPT, true),
            (PSBT_OUT_WITNESS_SCRIPT, true),
            (PSBT_OUT_TAP_INTERNAL_KEY, true),
            (PSBT_OUT_TAP_TREE, true),
            (PSBT_OUT_PROPRIETARY, false),
        ];
        #[cfg(feature = "silent-payments")]
        let cases: &[(u64, bool)] = &[
            (PSBT_OUT_REDEEM_SCRIPT, true),
            (PSBT_OUT_WITNESS_SCRIPT, true),
            (PSBT_OUT_TAP_INTERNAL_KEY, true),
            (PSBT_OUT_TAP_TREE, true),
            (PSBT_OUT_SP_V0_INFO, true),
            (PSBT_OUT_SP_V0_LABEL, true),
            (PSBT_OUT_PROPRIETARY, false),
        ];
        for &(type_value, is_unkeyed) in cases {
            let key = Key { type_value, key: vec![0x42] };
            if is_unkeyed {
                assert!(
                    matches!(
                        OutputStage::from_key(key).unwrap_err(),
                        OutputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(_))
                    ),
                    "type {type_value:#04x} should reject non-empty key data"
                );
            } else {
                let stage = OutputStage::from_key(key).unwrap();
                assert!(
                    !matches!(stage, OutputStage::DecodingUnknown { .. }),
                    "type {type_value:#04x} should route to a specific stage"
                );
            }
        }
    }

    #[test]
    fn read_limit_lifecycle() {
        let mut decoder = OutputMapDecoder::default();
        assert_eq!(decoder.read_limit(), 1, "fresh decoder should request 1 byte for separator");

        let mut bytes: &[u8] = &[crate::consts::PSBT_SEPARATOR];
        assert!(decoder.push_bytes(&mut bytes).unwrap().is_ready());
        assert_eq!(decoder.read_limit(), 0, "completed decoder should request no bytes");
    }
}
