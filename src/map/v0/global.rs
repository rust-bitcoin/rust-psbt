// SPDX-License-Identifier: CC0-1.0

//! PSBT v0 global map encoder and decoder.
//!
//! `<global-map> := <unsigned_tx> <xpub>* <proprietary>* <unknown>* 0x00`

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpub};
use bitcoin::locktime::absolute;
#[cfg(feature = "silent-payments")]
use bitcoin::CompressedPublicKey;
use bitcoin::{transaction, Amount, ScriptBuf, Sequence, Txid};
use bitcoin_consensus_encoding::{
    ByteVecDecoder, CompactSizeEncoder, Decoder, DecoderStatus, Encoder, EncoderStatus, IterEncoder,
};

use super::super::count::Count;
#[cfg(feature = "silent-payments")]
use super::super::global::{DleqKeyValueIter, EcdhKeyValueIter};
use super::super::global::{
    GlobalKeyType, GlobalUnknownKey, VersionValueDecoder, XpubKeyValueIter,
};
use super::super::SeparatorEncoder;
use super::unsigned_tx::{UnsignedTx, UnsignedTxEncoder};
#[cfg(test)]
use crate::consts::{
    PSBT_GLOBAL_FALLBACK_LOCKTIME, PSBT_GLOBAL_INPUT_COUNT, PSBT_GLOBAL_OUTPUT_COUNT,
    PSBT_GLOBAL_PROPRIETARY, PSBT_GLOBAL_TX_MODIFIABLE, PSBT_GLOBAL_TX_VERSION,
    PSBT_GLOBAL_VERSION, PSBT_GLOBAL_XPUB,
};
// Re-exported for tests; from_key uses GlobalKeyType enum.
#[cfg(all(test, feature = "silent-payments"))]
use crate::consts::{PSBT_GLOBAL_SP_DLEQ, PSBT_GLOBAL_SP_ECDH_SHARE};
use crate::consts::{PSBT_GLOBAL_UNSIGNED_TX, PSBT_SEPARATOR};
use crate::encoding::codecs::key_source::KeySourceDecoder;
use crate::map::error::{GlobalDecodeError, KeyDecodeError, XpubDecodeError};
use crate::map::framing::{KeyValueEncoder, ValueDecoder, ValueDecoderError};
use crate::map::{Key, KeyDecoder, Proprietary, ProprietaryKey, ProprietaryKeyValueIter, Unknown};
#[cfg(feature = "silent-payments")]
use crate::silent_payments::DleqProof;
use crate::version::{Version, VersionDecoderError};
use crate::{V0, V2};

pub(crate) struct GlobalMapEncoder<'e> {
    psbt: &'e crate::Psbt,
    state: State<'e>,
}

enum State<'e> {
    UnsignedTx(KeyValueEncoder<CompactSizeEncoder, UnsignedTxEncoder<'e>>),
    Xpubs(IterEncoder<XpubKeyValueIter<'e>>),
    Proprietaries(IterEncoder<ProprietaryKeyValueIter<'e>>),
    Unknowns(IterEncoder<crate::map::UnknownKeyValueIter<'e, GlobalUnknownKey>>),
    #[cfg(feature = "silent-payments")]
    Ecdh(IterEncoder<EcdhKeyValueIter<'e>>),
    #[cfg(feature = "silent-payments")]
    Dleq(IterEncoder<DleqKeyValueIter<'e>>),
    Separator(SeparatorEncoder),
    Done,
}

impl<'e> GlobalMapEncoder<'e> {
    pub(crate) fn new(v0: &'e crate::v0::PsbtV0) -> Self {
        Self { psbt: &v0.psbt, state: Self::unsigned_tx(v0) }
    }

    fn unsigned_tx(v0: &'e crate::v0::PsbtV0) -> State<'e> {
        State::UnsignedTx(KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_GLOBAL_UNSIGNED_TX),
            UnsignedTxEncoder::from_psbt(v0),
        ))
    }

    fn next_state(&self) -> State<'e> {
        match &self.state {
            State::UnsignedTx(_) => self.xpubs_or_next(),
            State::Xpubs(_) => self.proprietaries_or_next(),
            State::Proprietaries(_) => self.unknowns_or_next(),
            State::Unknowns(_) => self.ecdh_or_next(),
            #[cfg(feature = "silent-payments")]
            State::Ecdh(_) => self.dleq_or_next(),
            #[cfg(feature = "silent-payments")]
            State::Dleq(_) => State::Separator(SeparatorEncoder::new()),
            State::Separator(_) => State::Done,
            State::Done => State::Done,
        }
    }

    fn xpubs_or_next(&self) -> State<'e> {
        if self.psbt.global.xpubs.is_empty() {
            self.proprietaries_or_next()
        } else {
            State::Xpubs(IterEncoder::new(XpubKeyValueIter::new(self.psbt.global.xpubs.iter())))
        }
    }

    fn proprietaries_or_next(&self) -> State<'e> {
        if self.psbt.global.proprietaries.is_empty() {
            self.unknowns_or_next()
        } else {
            State::Proprietaries(IterEncoder::new(ProprietaryKeyValueIter(
                self.psbt.global.proprietaries.iter(),
            )))
        }
    }

    fn unknowns_or_next(&self) -> State<'e> {
        if self.psbt.global.unknowns.is_empty() {
            self.ecdh_or_next()
        } else {
            State::Unknowns(IterEncoder::new(crate::map::UnknownKeyValueIter::new(
                &self.psbt.global.unknowns,
            )))
        }
    }

    fn ecdh_or_next(&self) -> State<'e> {
        #[cfg(feature = "silent-payments")]
        if !self.psbt.global.sp_ecdh_shares.is_empty() {
            return State::Ecdh(IterEncoder::new(EcdhKeyValueIter::new(
                self.psbt.global.sp_ecdh_shares.iter(),
            )));
        }
        self.dleq_or_next()
    }

    fn dleq_or_next(&self) -> State<'e> {
        #[cfg(feature = "silent-payments")]
        if !self.psbt.global.sp_dleq_proofs.is_empty() {
            return State::Dleq(IterEncoder::new(DleqKeyValueIter::new(
                self.psbt.global.sp_dleq_proofs.iter(),
            )));
        }
        State::Separator(SeparatorEncoder::new())
    }
}

impl Encoder for GlobalMapEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        match &self.state {
            State::UnsignedTx(e) => e.current_chunk(),
            State::Xpubs(e) => e.current_chunk(),
            State::Proprietaries(e) => e.current_chunk(),
            State::Unknowns(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            State::Ecdh(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            State::Dleq(e) => e.current_chunk(),
            State::Separator(e) => e.current_chunk(),
            State::Done => &[],
        }
    }

    fn advance(&mut self) -> EncoderStatus {
        let state_finished = match &mut self.state {
            State::UnsignedTx(e) => e.advance().has_finished(),
            State::Xpubs(e) => e.advance().has_finished(),
            State::Proprietaries(e) => e.advance().has_finished(),
            State::Unknowns(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            State::Ecdh(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            State::Dleq(e) => e.advance().has_finished(),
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

/// Information decoded out of a v0 global into a v2 global with input and output data.
pub(crate) type V0GlobalInfo =
    (crate::Global, Vec<(Txid, u32, Sequence)>, Vec<(Amount, ScriptBuf)>);

#[derive(Debug, Default)]
enum Stage {
    #[default]
    DecodingSeparator,
    DecodingKey(KeyDecoder),
    DecodingUnsignedTx {
        key: Key,
        decoder: ValueDecoder<UnsignedTx>,
    },
    DecodingXpub {
        key: Key,
        decoder: KeySourceDecoder,
    },
    DecodingVersion {
        key: Key,
        decoder: VersionValueDecoder,
    },
    DecodingProprietary {
        key: Key,
        decoder: ByteVecDecoder,
    },
    DecodingUnknown {
        key: GlobalUnknownKey,
        decoder: ByteVecDecoder,
    },
    #[cfg(feature = "silent-payments")]
    DecodingSpEcdhShare {
        key: Key,
        decoder: ValueDecoder<CompressedPublicKey>,
    },
    #[cfg(feature = "silent-payments")]
    DecodingSpDleqProof {
        key: Key,
        decoder: ValueDecoder<DleqProof>,
    },
    Done(V0GlobalInfo),
    Errored,
}

impl Stage {
    fn from_key(key: Key) -> Result<Self, GlobalDecodeError> {
        match GlobalKeyType::from_u64(key.type_value) {
            Some(GlobalKeyType::UnsignedTx) => {
                if !key.key.is_empty() {
                    return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingUnsignedTx { key, decoder: ValueDecoder::default() })
            }
            Some(GlobalKeyType::Xpub) =>
                Ok(Self::DecodingXpub { key, decoder: KeySourceDecoder::default() }),
            Some(GlobalKeyType::Version) => {
                if !key.key.is_empty() {
                    return Err(GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingVersion { key, decoder: VersionValueDecoder::default() })
            }
            Some(GlobalKeyType::Proprietary) =>
                Ok(Self::DecodingProprietary { key, decoder: ByteVecDecoder::new() }),
            #[cfg(feature = "silent-payments")]
            Some(GlobalKeyType::SpEcdhShare) =>
                Ok(Self::DecodingSpEcdhShare { key, decoder: ValueDecoder::default() }),
            #[cfg(feature = "silent-payments")]
            Some(GlobalKeyType::SpDleq) =>
                Ok(Self::DecodingSpDleqProof { key, decoder: ValueDecoder::default() }),
            Some(GlobalKeyType::TxVersion)
            | Some(GlobalKeyType::FallbackLocktime)
            | Some(GlobalKeyType::InputCount)
            | Some(GlobalKeyType::OutputCount)
            | Some(GlobalKeyType::TxModifiable) =>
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

#[derive(Debug, Default)]
pub(crate) struct GlobalMapDecoder {
    stage: Stage,
    version: Option<Version>,
    tx_version: Option<transaction::Version>,
    xpubs: BTreeMap<Xpub, (Fingerprint, DerivationPath)>,
    #[cfg(feature = "silent-payments")]
    sp_ecdh_shares: BTreeMap<CompressedPublicKey, CompressedPublicKey>,
    #[cfg(feature = "silent-payments")]
    sp_dleq_proofs: BTreeMap<CompressedPublicKey, DleqProof>,
    proprietaries: BTreeMap<ProprietaryKey, Proprietary>,
    unknowns: BTreeMap<GlobalUnknownKey, Unknown>,
    tx_inputs: Option<Vec<(Txid, u32, Sequence)>>,
    tx_outputs: Option<Vec<(Amount, ScriptBuf)>>,
    tx_lock_time: Option<absolute::LockTime>,
}

impl Decoder for GlobalMapDecoder {
    type Output = V0GlobalInfo;
    type Error = GlobalDecodeError;

    #[allow(clippy::too_many_lines)]
    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<DecoderStatus, Self::Error> {
        if matches!(&self.stage, Stage::Done(_)) {
            return Ok(DecoderStatus::Ready);
        }

        loop {
            if matches!(&self.stage, Stage::DecodingSeparator) {
                match bytes.split_first() {
                    Some((&PSBT_SEPARATOR, rest)) => {
                        *bytes = rest;
                        let tx_version =
                            self.tx_version.ok_or(GlobalDecodeError::MissingUnsignedTx)?;
                        let tx_inputs =
                            self.tx_inputs.take().ok_or(GlobalDecodeError::MissingUnsignedTx)?;
                        let tx_outputs =
                            self.tx_outputs.take().ok_or(GlobalDecodeError::MissingUnsignedTx)?;
                        let lock_time =
                            self.tx_lock_time.ok_or(GlobalDecodeError::MissingUnsignedTx)?;

                        #[cfg(feature = "silent-payments")]
                        {
                            if !self.sp_ecdh_shares.keys().eq(self.sp_dleq_proofs.keys()) {
                                return Err(GlobalDecodeError::SpFieldMismatch);
                            }
                        }

                        let mut global = crate::Global::default();
                        // Collapse an explicit-zero fallback to None: v0 cannot
                        // distinguish the two, and BIP-370 treats both as zero anyway.
                        if lock_time != absolute::LockTime::ZERO {
                            global = global.with_fallback_lock_time(lock_time);
                        }
                        global.tx_version = tx_version;
                        global.input_count = Count::from(tx_inputs.len());
                        global.output_count = Count::from(tx_outputs.len());
                        global.xpubs = core::mem::take(&mut self.xpubs);
                        #[cfg(feature = "silent-payments")]
                        {
                            global.sp_ecdh_shares = core::mem::take(&mut self.sp_ecdh_shares);
                            global.sp_dleq_proofs = core::mem::take(&mut self.sp_dleq_proofs);
                        }
                        global.proprietaries = core::mem::take(&mut self.proprietaries);
                        global.unknowns = core::mem::take(&mut self.unknowns);
                        self.stage = Stage::Done((global, tx_inputs, tx_outputs));
                        return Ok(DecoderStatus::Ready);
                    }
                    Some((_, _)) => {
                        self.stage = Stage::DecodingKey(KeyDecoder::default());
                    }
                    None => return Ok(DecoderStatus::NeedsMore),
                }
            }

            let status = match &mut self.stage {
                Stage::DecodingKey(d) =>
                    d.push_bytes(bytes).map_err(GlobalDecodeError::KeyDecode)?,
                Stage::DecodingVersion { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::Version)?,
                Stage::DecodingUnsignedTx { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::UnsignedTx)?,
                Stage::DecodingXpub { ref mut decoder, .. } => decoder
                    .push_bytes(bytes)
                    .map_err(|e| GlobalDecodeError::Xpub(XpubDecodeError::KeySource(e)))?,
                Stage::DecodingProprietary { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::UnknownValue)?,
                Stage::DecodingUnknown { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::UnknownValue)?,
                #[cfg(feature = "silent-payments")]
                Stage::DecodingSpEcdhShare { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::SpEcdh)?,
                #[cfg(feature = "silent-payments")]
                Stage::DecodingSpDleqProof { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(GlobalDecodeError::SpDleq)?,
                Stage::Done(_) => return Ok(DecoderStatus::Ready),
                Stage::DecodingSeparator | Stage::Errored => {
                    panic!("call to push_bytes() in unexpected stage")
                }
            };

            if status.needs_more() {
                return Ok(DecoderStatus::NeedsMore);
            }

            let old = core::mem::replace(&mut self.stage, Stage::Errored);
            match old {
                Stage::DecodingKey(decoder) => {
                    let key = decoder.end().map_err(GlobalDecodeError::KeyDecode)?;
                    self.stage = Stage::from_key(key)?;
                }
                Stage::DecodingVersion { key, decoder } => {
                    let version = decoder.end().map_err(|e| {
                        if let ValueDecoderError::Inner(VersionDecoderError::UnsupportedVersion(
                            v,
                        )) = &e
                        {
                            return GlobalDecodeError::WrongVersion(v.version());
                        }
                        GlobalDecodeError::Version(e)
                    })?;
                    if version != V0 {
                        return Err(GlobalDecodeError::WrongVersion(version.to_u32()));
                    }
                    if self.version.is_some() {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    self.version = Some(V2);
                    self.stage = Stage::DecodingSeparator;
                }
                Stage::DecodingUnsignedTx { key, decoder } => {
                    if self.tx_version.is_some() {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    let UnsignedTx { version, inputs: tx_inputs, outputs: tx_outputs, lock_time } =
                        decoder.end().map_err(GlobalDecodeError::UnsignedTx)?;
                    self.tx_version = Some(version);
                    self.tx_inputs = Some(tx_inputs);
                    self.tx_outputs = Some(tx_outputs);
                    self.tx_lock_time = Some(lock_time);
                    self.stage = Stage::DecodingSeparator;
                }
                Stage::DecodingXpub { key, decoder } => {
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
                    self.stage = Stage::DecodingSeparator;
                }
                Stage::DecodingProprietary { key, decoder } => {
                    let value = decoder.end().map_err(GlobalDecodeError::UnknownValue)?;
                    let prop_key = core::convert::TryInto::<ProprietaryKey>::try_into(key)
                        .map_err(|_| {
                            GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidProprietaryKey)
                        })?;
                    if self.proprietaries.contains_key(&prop_key) {
                        return Err(GlobalDecodeError::DuplicateKey(prop_key.to_key()));
                    }
                    self.proprietaries.insert(prop_key, Proprietary(value));
                    self.stage = Stage::DecodingSeparator;
                }
                Stage::DecodingUnknown { key, decoder } => {
                    let value = decoder.end().map_err(GlobalDecodeError::UnknownValue)?;
                    if self.unknowns.contains_key(&key) {
                        return Err(GlobalDecodeError::DuplicateKey(key.into_key()));
                    }
                    self.unknowns.insert(key, Unknown(value));
                    self.stage = Stage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                Stage::DecodingSpEcdhShare { key, decoder } => {
                    let share = decoder.end().map_err(GlobalDecodeError::SpEcdh)?;
                    let scan_key = CompressedPublicKey::from_slice(&key.key).map_err(|_| {
                        GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidProprietaryKey)
                    })?;
                    if self.sp_ecdh_shares.contains_key(&scan_key) {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    self.sp_ecdh_shares.insert(scan_key, share);
                    self.stage = Stage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                Stage::DecodingSpDleqProof { key, decoder } => {
                    let proof = decoder.end().map_err(GlobalDecodeError::SpDleq)?;
                    let scan_key = CompressedPublicKey::from_slice(&key.key).map_err(|_| {
                        GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidProprietaryKey)
                    })?;
                    if self.sp_dleq_proofs.contains_key(&scan_key) {
                        return Err(GlobalDecodeError::DuplicateKey(key));
                    }
                    self.sp_dleq_proofs.insert(scan_key, proof);
                    self.stage = Stage::DecodingSeparator;
                }
                Stage::Done(_) => return Ok(DecoderStatus::Ready),
                Stage::DecodingSeparator | Stage::Errored => unreachable!(),
            }
        }
    }

    fn read_limit(&self) -> usize {
        match &self.stage {
            Stage::DecodingUnsignedTx { ref decoder, .. } => decoder.read_limit(),
            Stage::DecodingKey(d) => d.read_limit(),
            Stage::DecodingVersion { ref decoder, .. } => decoder.read_limit(),
            Stage::DecodingXpub { ref decoder, .. } => decoder.read_limit(),
            Stage::DecodingProprietary { ref decoder, .. } => decoder.read_limit(),
            Stage::DecodingUnknown { ref decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            Stage::DecodingSpEcdhShare { ref decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            Stage::DecodingSpDleqProof { ref decoder, .. } => decoder.read_limit(),
            Stage::Done(_) | Stage::Errored => 0,
            Stage::DecodingSeparator => 1,
        }
    }

    fn end(self) -> Result<Self::Output, Self::Error> {
        match self.stage {
            Stage::Done(v0) => Ok(v0),
            _ => Err(GlobalDecodeError::EarlyEnd),
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin_consensus_encoding::{
        drain_to_vec, BytesEncoder, CompactSizeEncoder, Decoder, Encoder2,
    };

    use super::*;
    use crate::consts;

    const TEST_XPUB: &str =
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    const TEST_XPUB_2: &str =
        "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";

    /// Drain a [`KeyValueEncoder`] into the byte payload for the decoder.
    fn encode_kv(key_type: u64, key_data: &[u8], value: &[u8]) -> Vec<u8> {
        drain_to_vec(&mut KeyValueEncoder::from_sized_kv(
            Encoder2::new(
                CompactSizeEncoder::new_u64(key_type),
                BytesEncoder::without_length_prefix(key_data),
            ),
            BytesEncoder::without_length_prefix(value),
        ))
    }

    /// Minimal unsigned tx for testing (version 2, 0 inputs, 0 outputs, locktime 0).
    const MINIMAL_UNSIGNED_TX: [u8; 10] =
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

    #[test]
    fn rejects_duplicate_unsigned_tx_key() {
        let mut dec = GlobalMapDecoder::default();
        let _ = dec.push_bytes(&mut &*encode_kv(
            consts::PSBT_GLOBAL_UNSIGNED_TX,
            &[],
            &MINIMAL_UNSIGNED_TX,
        ));
        let err = dec
            .push_bytes(&mut &*encode_kv(
                consts::PSBT_GLOBAL_UNSIGNED_TX,
                &[],
                &MINIMAL_UNSIGNED_TX,
            ))
            .unwrap_err();
        assert!(matches!(err, GlobalDecodeError::DuplicateKey(_)));
    }

    #[test]
    fn rejects_version_value_wrong_length() {
        let mut dec = GlobalMapDecoder::default();
        let err = dec
            .push_bytes(&mut &*encode_kv(consts::PSBT_GLOBAL_VERSION, &[], &[0; 5]))
            .unwrap_err();
        assert!(matches!(err, GlobalDecodeError::Version(_)), "expected Version, got {err:?}");
    }

    #[test]
    fn rejects_nonzero_version_in_v0_map() {
        let mut dec = GlobalMapDecoder::default();
        let err = dec
            .push_bytes(&mut &*encode_kv(consts::PSBT_GLOBAL_VERSION, &[], &[2, 0, 0, 0]))
            .unwrap_err();
        assert!(matches!(err, GlobalDecodeError::WrongVersion(2)));
    }

    #[test]
    fn rejects_nonempty_version_key_data() {
        let mut dec = GlobalMapDecoder::default();
        let err = dec
            .push_bytes(&mut &*encode_kv(
                consts::PSBT_GLOBAL_VERSION,
                &[1], // non-empty key data, version keys must have none.
                &[0, 0, 0, 0],
            ))
            .unwrap_err();
        assert!(matches!(err, GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(_))));
    }

    #[test]
    fn decodes_xpub_with_and_without_derivation() {
        // Fingerprint only (value length 4).
        let xpub: Xpub = TEST_XPUB.parse().unwrap();
        let mut dec = GlobalMapDecoder::default();
        let status = dec
            .push_bytes(&mut &*encode_kv(
                consts::PSBT_GLOBAL_XPUB,
                &xpub.encode(),
                xpub.fingerprint().as_bytes(),
            ))
            .unwrap();
        assert!(status.needs_more());

        // Fingerprint + one child (total 8 bytes).
        let xpub2: Xpub = TEST_XPUB_2.parse().unwrap();
        let mut dec2 = GlobalMapDecoder::default();
        let mut value = xpub2.fingerprint().as_bytes().to_vec();
        value.extend_from_slice(&[0; 4]);
        let status = dec2
            .push_bytes(&mut &*encode_kv(consts::PSBT_GLOBAL_XPUB, &xpub2.encode(), &value))
            .unwrap();
        assert!(status.needs_more());
    }

    #[test]
    fn rejects_xpub_value_too_short() {
        let xpub: Xpub = TEST_XPUB.parse().unwrap();
        let mut dec = GlobalMapDecoder::default();
        let err = dec
            .push_bytes(&mut &*encode_kv(
                consts::PSBT_GLOBAL_XPUB,
                &xpub.encode(),
                &xpub.fingerprint().as_bytes()[..3],
            ))
            .unwrap_err();
        assert!(matches!(err, GlobalDecodeError::Xpub(_)));
    }

    #[test]
    fn rejects_xpub_depth_mismatch() {
        // A depth-0 master xpub must not carry a non-empty origin path.
        let xpub: Xpub = TEST_XPUB.parse().unwrap();
        let mut dec = GlobalMapDecoder::default();
        let mut value = xpub.fingerprint().as_bytes().to_vec();
        value.extend_from_slice(&[0; 4]);
        let err = dec
            .push_bytes(&mut &*encode_kv(consts::PSBT_GLOBAL_XPUB, &xpub.encode(), &value))
            .unwrap_err();
        assert!(matches!(err, GlobalDecodeError::Xpub(XpubDecodeError::DepthMismatch)));
    }

    #[test]
    fn read_limit_lifecycle() {
        let mut dec = GlobalMapDecoder::default();
        assert_eq!(dec.read_limit(), 1, "fresh decoder should request bytes");
        let _ = dec
            .push_bytes(&mut &*encode_kv(
                consts::PSBT_GLOBAL_UNSIGNED_TX,
                &[],
                &MINIMAL_UNSIGNED_TX,
            ))
            .unwrap();

        // Push the separator to finish the map.
        let mut sep: &[u8] = &[crate::consts::PSBT_SEPARATOR];
        let status = dec.push_bytes(&mut sep).unwrap();
        assert!(status.is_ready());
        assert_eq!(dec.read_limit(), 0, "completed decoder should request no bytes");
    }

    #[test]
    fn rejects_xpub_derivation_not_multiple_of_4() {
        let xpub: Xpub = TEST_XPUB.parse().unwrap();
        let mut dec = GlobalMapDecoder::default();

        let mut value = xpub.fingerprint().as_bytes().to_vec();
        value.extend_from_slice(&[0; 5]);
        let err = dec
            .push_bytes(&mut &*encode_kv(consts::PSBT_GLOBAL_XPUB, &xpub.encode(), &value))
            .unwrap_err();
        assert!(matches!(err, GlobalDecodeError::Xpub(_)));
    }

    #[test]
    fn v0_rejects_v2_only_global_keys() {
        let excluded: &[u64] = &[
            PSBT_GLOBAL_TX_VERSION,
            PSBT_GLOBAL_FALLBACK_LOCKTIME,
            PSBT_GLOBAL_INPUT_COUNT,
            PSBT_GLOBAL_OUTPUT_COUNT,
            PSBT_GLOBAL_TX_MODIFIABLE,
        ];
        for &type_value in excluded {
            let key = Key { type_value, key: alloc::vec![] };
            let err = Stage::from_key(key).unwrap_err();
            assert!(
                matches!(err, GlobalDecodeError::KeyDecode(KeyDecodeError::ExcludedKey { .. })),
                "type {type_value:#04x} should be rejected with ExcludedKey, got {err:?}"
            );
        }
    }

    #[test]
    fn key_data_validation() {
        let cases: &[(u64, bool)] = &[
            (PSBT_GLOBAL_UNSIGNED_TX, true),
            (PSBT_GLOBAL_VERSION, true),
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
                        Stage::from_key(key).unwrap_err(),
                        GlobalDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(_))
                    ),
                    "type {type_value:#04x} should reject non-empty key data"
                );
            } else {
                let stage = Stage::from_key(key).unwrap();
                assert!(
                    !matches!(stage, Stage::DecodingUnknown { .. }),
                    "type {type_value:#04x} should route to a specific stage"
                );
            }
        }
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

        let mut bytes = alloc::vec![
            // Key-length | type 0x00 | value-length | unsigned transaction.
            0x01, 0x00, 0x0a,
        ];
        bytes.extend_from_slice(&MINIMAL_UNSIGNED_TX);
        // ECDH share pair: key-length 34 | type 0x07 | scan key | value-length 33 | share.
        bytes.extend_from_slice(&[0x22, consts::PSBT_GLOBAL_SP_ECDH_SHARE as u8]);
        bytes.extend_from_slice(&SCAN_A);
        bytes.push(0x21);
        bytes.extend_from_slice(&SHARE_A);
        // DLEQ proof pair keyed by a different scan key: type 0x08, value-length 64.
        bytes.extend_from_slice(&[0x22, consts::PSBT_GLOBAL_SP_DLEQ as u8]);
        bytes.extend_from_slice(&SCAN_B);
        bytes.push(0x40);
        bytes.extend_from_slice(&PROOF_A);
        bytes.push(crate::consts::PSBT_SEPARATOR);

        let mut dec = GlobalMapDecoder::default();
        let err = dec
            .push_bytes(&mut bytes.as_slice())
            .expect_err("decoding must reject an ECDH share without a matching proof");
        assert!(matches!(err, GlobalDecodeError::SpFieldMismatch));
    }
}
