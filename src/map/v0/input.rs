// SPDX-License-Identifier: CC0-1.0

//! PSBT v0 input map encoder and decoder.
//!
//! v0 inputs omit `previous_txid`, `spent_output_index`, `sequence`,
//! `min_time`, and `min_height`, those come from the unsigned transaction.

use alloc::collections::{btree_map, BTreeMap};
use alloc::vec::Vec;

use bitcoin::bip32::KeySource;
use bitcoin::hashes::{hash160, ripemd160, sha256, sha256d, Hash};
use bitcoin::key::{PublicKey, XOnlyPublicKey};
use bitcoin::taproot::{ControlBlock, TapLeafHash, TapNodeHash};
#[cfg(feature = "silent-payments")]
use bitcoin::CompressedPublicKey;
use bitcoin::{ecdsa, taproot, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, Txid, Witness};
use bitcoin_consensus_encoding::{
    ByteVecDecoder, CompactSizeEncoder, Decode, Decoder, DecoderStatus, Encoder, EncoderStatus,
    ExactVecDecoderWith, IterEncoder,
};

use super::super::input::{
    Bip32DerivationIter, FinalScriptWitnessPair, Hash160Iter, Hash256Iter, InputKeyType,
    InputUnknownKey, PartialSigIter, PorCommitmentPair, Ripemd160Iter, Sha256Iter, SighashPair,
    TapKeyOriginIter, TapKeySigPair, TapMerkleRootPair, TapScriptIter, TapScriptSigIter,
    WitnessUtxoPair,
};
#[cfg(feature = "silent-payments")]
use super::super::input::{DleqPairIter, EcdhPairIter};
use super::super::por_commitment::PorCommitment;
use super::super::{
    Key, KeyDecoder, Preimage, Proprietary, ProprietaryKey, ProprietaryKeyValueIter, ScriptPair,
    SeparatorEncoder, TapInternalKeyPair, Unknown, UnknownKeyValueIter,
};
use crate::consts::{
    PSBT_IN_FINAL_SCRIPTSIG, PSBT_IN_FINAL_SCRIPTWITNESS, PSBT_IN_NON_WITNESS_UTXO,
    PSBT_IN_POR_COMMITMENT, PSBT_IN_REDEEM_SCRIPT, PSBT_IN_SIGHASH_TYPE, PSBT_IN_TAP_INTERNAL_KEY,
    PSBT_IN_TAP_KEY_SIG, PSBT_IN_TAP_MERKLE_ROOT, PSBT_IN_WITNESS_SCRIPT, PSBT_IN_WITNESS_UTXO,
    PSBT_SEPARATOR,
};
// Re-exported for tests; from_key uses InputKeyType enum.
#[cfg(test)]
use crate::consts::{
    PSBT_IN_HASH160, PSBT_IN_HASH256, PSBT_IN_PROPRIETARY, PSBT_IN_RIPEMD160, PSBT_IN_SHA256,
};
use crate::encoding::codecs::ecdsa_signature::EcdsaSignatureDecoder;
use crate::encoding::codecs::key_source::KeySourceDecoder;
use crate::encoding::codecs::leaf_script::{LeafScriptDecoder, TapLeafScript};
use crate::encoding::codecs::taproot_signature::TaprootSignatureDecoder;
use crate::encoding::{PsbtDecode, PsbtEncode};
use crate::input::Input;
use crate::map::error::{InputDecodeError, KeyDecodeError};
use crate::map::framing::{KeyValueEncoder, ValueDecoder};
use crate::map::PreimageMap;
use crate::sighash_type::PsbtSighashType;
#[cfg(feature = "silent-payments")]
use crate::silent_payments::DleqProof;
use crate::tap_key_origin::TapKeyOriginDecoder;

pub struct InputMapEncoder<'e> {
    input: &'e Input,
    state: State<'e>,
}

enum State<'e> {
    NonWitnessUtxo(
        KeyValueEncoder<
            CompactSizeEncoder,
            crate::encoding::ExactLenEncoder<'e, bitcoin::Transaction>,
        >,
    ),
    WitnessUtxo(WitnessUtxoPair<'e>),
    PartialSigs(IterEncoder<PartialSigIter<'e>>),
    SighashType(SighashPair<'e>),
    RedeemScript(ScriptPair<'e>),
    WitnessScript(ScriptPair<'e>),
    Bip32Derivations(IterEncoder<Bip32DerivationIter<'e>>),
    FinalScriptSig(ScriptPair<'e>),
    FinalScriptWitness(FinalScriptWitnessPair<'e>),
    PorCommitment(PorCommitmentPair<'e>),
    Ripemd160Preimages(IterEncoder<Ripemd160Iter<'e>>),
    Sha256Preimages(IterEncoder<Sha256Iter<'e>>),
    Hash160Preimages(IterEncoder<Hash160Iter<'e>>),
    Hash256Preimages(IterEncoder<Hash256Iter<'e>>),
    TapKeySig(TapKeySigPair<'e>),
    TapScriptSigs(IterEncoder<TapScriptSigIter<'e>>),
    TapScripts(IterEncoder<TapScriptIter<'e>>),
    TapKeyOrigins(IterEncoder<TapKeyOriginIter<'e>>),
    TapInternalKey(TapInternalKeyPair<'e>),
    TapMerkleRoot(TapMerkleRootPair<'e>),
    Proprietaries(IterEncoder<ProprietaryKeyValueIter<'e>>),
    Unknowns(IterEncoder<UnknownKeyValueIter<'e, InputUnknownKey>>),
    #[cfg(feature = "silent-payments")]
    Ecdh(IterEncoder<EcdhPairIter<'e>>),
    #[cfg(feature = "silent-payments")]
    Dleq(IterEncoder<DleqPairIter<'e>>),
    Separator(SeparatorEncoder),
    Done,
}

impl<'e> InputMapEncoder<'e> {
    pub(crate) fn new(input: &'e Input) -> Self {
        Self { input, state: Self::non_witness_utxo_or_next(input) }
    }

    fn next_state(&self) -> State<'e> {
        match &self.state {
            State::NonWitnessUtxo(_) => Self::witness_utxo_or_next(self.input),
            State::WitnessUtxo(_) => Self::partial_sigs_or_next(self.input),
            State::PartialSigs(_) => Self::sighash_or_next(self.input),
            State::SighashType(_) => Self::redeem_script_or_next(self.input),
            State::RedeemScript(_) => Self::witness_script_or_next(self.input),
            State::WitnessScript(_) => Self::bip32_or_next(self.input),
            State::Bip32Derivations(_) => Self::final_script_sig_or_next(self.input),
            State::FinalScriptSig(_) => Self::final_script_witness_or_next(self.input),
            State::FinalScriptWitness(_) => Self::por_commitment_or_next(self.input),
            State::PorCommitment(_) => Self::ripemd160_or_next(self.input),
            State::Ripemd160Preimages(_) => Self::sha256_or_next(self.input),
            State::Sha256Preimages(_) => Self::hash160_or_next(self.input),
            State::Hash160Preimages(_) => Self::hash256_or_next(self.input),
            State::Hash256Preimages(_) => Self::tap_key_sig_or_next(self.input),
            State::TapKeySig(_) => Self::tap_script_sigs_or_next(self.input),
            State::TapScriptSigs(_) => Self::tap_scripts_or_next(self.input),
            State::TapScripts(_) => Self::tap_key_origins_or_next(self.input),
            State::TapKeyOrigins(_) => Self::tap_internal_key_or_next(self.input),
            State::TapInternalKey(_) => Self::tap_merkle_root_or_next(self.input),
            State::TapMerkleRoot(_) => Self::proprietaries_or_next(self.input),
            State::Proprietaries(_) => Self::unknowns_or_next(self.input),
            State::Unknowns(_) => Self::ecdh_or_next(self.input),
            #[cfg(feature = "silent-payments")]
            State::Ecdh(_) => Self::dleq_or_next(self.input),
            #[cfg(feature = "silent-payments")]
            State::Dleq(_) => State::Separator(SeparatorEncoder::new()),
            State::Separator(_) => State::Done,
            State::Done => State::Done,
        }
    }

    fn non_witness_utxo_or_next(input: &'e Input) -> State<'e> {
        if let Some(tx) = &input.non_witness_utxo {
            State::NonWitnessUtxo(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_NON_WITNESS_UTXO),
                crate::encoding::ExactLenEncoder::new(tx, tx.total_size()),
            ))
        } else {
            Self::witness_utxo_or_next(input)
        }
    }

    fn witness_utxo_or_next(input: &'e Input) -> State<'e> {
        if let Some(tx_out) = &input.witness_utxo {
            State::WitnessUtxo(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_WITNESS_UTXO),
                tx_out.psbt_encoder(),
            ))
        } else {
            Self::partial_sigs_or_next(input)
        }
    }

    fn partial_sigs_or_next(input: &'e Input) -> State<'e> {
        if !input.partial_sigs.is_empty() {
            State::PartialSigs(IterEncoder::new(PartialSigIter::new(input.partial_sigs.iter())))
        } else {
            Self::sighash_or_next(input)
        }
    }

    fn sighash_or_next(input: &'e Input) -> State<'e> {
        if let Some(st) = &input.sighash_type {
            State::SighashType(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_SIGHASH_TYPE),
                st.psbt_encoder(),
            ))
        } else {
            Self::redeem_script_or_next(input)
        }
    }

    fn redeem_script_or_next(input: &'e Input) -> State<'e> {
        if let Some(rs) = &input.redeem_script {
            State::RedeemScript(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_REDEEM_SCRIPT),
                rs.psbt_encoder(),
            ))
        } else {
            Self::witness_script_or_next(input)
        }
    }

    fn witness_script_or_next(input: &'e Input) -> State<'e> {
        if let Some(ws) = &input.witness_script {
            State::WitnessScript(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_WITNESS_SCRIPT),
                ws.psbt_encoder(),
            ))
        } else {
            Self::bip32_or_next(input)
        }
    }

    fn bip32_or_next(input: &'e Input) -> State<'e> {
        if !input.bip32_derivations.is_empty() {
            State::Bip32Derivations(IterEncoder::new(Bip32DerivationIter::new(
                input.bip32_derivations.iter(),
            )))
        } else {
            Self::final_script_sig_or_next(input)
        }
    }

    fn final_script_sig_or_next(input: &'e Input) -> State<'e> {
        if let Some(fs) = &input.final_script_sig {
            State::FinalScriptSig(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_FINAL_SCRIPTSIG),
                fs.psbt_encoder(),
            ))
        } else {
            Self::final_script_witness_or_next(input)
        }
    }

    fn final_script_witness_or_next(input: &'e Input) -> State<'e> {
        if let Some(witness) = &input.final_script_witness {
            State::FinalScriptWitness(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_FINAL_SCRIPTWITNESS),
                crate::encoding::ExactLenEncoder::new(witness, witness.size()),
            ))
        } else {
            Self::por_commitment_or_next(input)
        }
    }

    fn por_commitment_or_next(input: &'e Input) -> State<'e> {
        if let Some(msg) = &input.por_commitment {
            State::PorCommitment(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_POR_COMMITMENT),
                msg.psbt_encoder(),
            ))
        } else {
            Self::ripemd160_or_next(input)
        }
    }

    fn ripemd160_or_next(input: &'e Input) -> State<'e> {
        if !input.ripemd160_preimages.is_empty() {
            State::Ripemd160Preimages(IterEncoder::new(Ripemd160Iter::new(
                input.ripemd160_preimages.iter(),
            )))
        } else {
            Self::sha256_or_next(input)
        }
    }

    fn sha256_or_next(input: &'e Input) -> State<'e> {
        if !input.sha256_preimages.is_empty() {
            State::Sha256Preimages(IterEncoder::new(Sha256Iter::new(input.sha256_preimages.iter())))
        } else {
            Self::hash160_or_next(input)
        }
    }

    fn hash160_or_next(input: &'e Input) -> State<'e> {
        if !input.hash160_preimages.is_empty() {
            State::Hash160Preimages(IterEncoder::new(Hash160Iter::new(
                input.hash160_preimages.iter(),
            )))
        } else {
            Self::hash256_or_next(input)
        }
    }

    fn hash256_or_next(input: &'e Input) -> State<'e> {
        if !input.hash256_preimages.is_empty() {
            State::Hash256Preimages(IterEncoder::new(Hash256Iter::new(
                input.hash256_preimages.iter(),
            )))
        } else {
            Self::tap_key_sig_or_next(input)
        }
    }

    fn tap_key_sig_or_next(input: &'e Input) -> State<'e> {
        if let Some(sig) = &input.tap_key_sig {
            State::TapKeySig(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_TAP_KEY_SIG),
                sig.psbt_encoder(),
            ))
        } else {
            Self::tap_script_sigs_or_next(input)
        }
    }

    fn tap_script_sigs_or_next(input: &'e Input) -> State<'e> {
        if !input.tap_script_sigs.is_empty() {
            State::TapScriptSigs(IterEncoder::new(TapScriptSigIter::new(
                input.tap_script_sigs.iter(),
            )))
        } else {
            Self::tap_scripts_or_next(input)
        }
    }

    fn tap_scripts_or_next(input: &'e Input) -> State<'e> {
        if !input.tap_scripts.is_empty() {
            State::TapScripts(IterEncoder::new(TapScriptIter::new(input.tap_scripts.iter())))
        } else {
            Self::tap_key_origins_or_next(input)
        }
    }

    fn tap_key_origins_or_next(input: &'e Input) -> State<'e> {
        if !input.tap_key_origins.is_empty() {
            State::TapKeyOrigins(IterEncoder::new(TapKeyOriginIter::new(
                input.tap_key_origins.iter(),
            )))
        } else {
            Self::tap_internal_key_or_next(input)
        }
    }

    fn tap_internal_key_or_next(input: &'e Input) -> State<'e> {
        if let Some(key) = input.tap_internal_key {
            State::TapInternalKey(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_TAP_INTERNAL_KEY),
                key.psbt_encoder(),
            ))
        } else {
            Self::tap_merkle_root_or_next(input)
        }
    }

    fn tap_merkle_root_or_next(input: &'e Input) -> State<'e> {
        if let Some(root) = input.tap_merkle_root {
            State::TapMerkleRoot(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_TAP_MERKLE_ROOT),
                root.psbt_encoder(),
            ))
        } else {
            Self::proprietaries_or_next(input)
        }
    }

    fn proprietaries_or_next(input: &'e Input) -> State<'e> {
        if !input.proprietaries.is_empty() {
            State::Proprietaries(IterEncoder::new(ProprietaryKeyValueIter(
                input.proprietaries.iter(),
            )))
        } else {
            Self::unknowns_or_next(input)
        }
    }

    fn unknowns_or_next(input: &'e Input) -> State<'e> {
        if !input.unknowns.is_empty() {
            return State::Unknowns(IterEncoder::new(UnknownKeyValueIter::new(&input.unknowns)));
        }
        Self::ecdh_or_next(input)
    }

    fn ecdh_or_next(_input: &'e Input) -> State<'e> {
        #[cfg(feature = "silent-payments")]
        {
            if !_input.sp_ecdh_shares.is_empty() {
                return State::Ecdh(IterEncoder::new(EcdhPairIter::new(
                    _input.sp_ecdh_shares.iter(),
                )));
            }
            Self::dleq_or_next(_input)
        }
        #[cfg(not(feature = "silent-payments"))]
        State::Separator(SeparatorEncoder::new())
    }

    #[cfg(feature = "silent-payments")]
    fn dleq_or_next(input: &'e Input) -> State<'e> {
        if !input.sp_dleq_proofs.is_empty() {
            return State::Dleq(IterEncoder::new(DleqPairIter::new(input.sp_dleq_proofs.iter())));
        }
        State::Separator(SeparatorEncoder::new())
    }
}

impl Encoder for InputMapEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        match &self.state {
            State::NonWitnessUtxo(e) => e.current_chunk(),
            State::WitnessUtxo(e) => e.current_chunk(),
            State::PartialSigs(e) => e.current_chunk(),
            State::SighashType(e) => e.current_chunk(),
            State::RedeemScript(e) => e.current_chunk(),
            State::WitnessScript(e) => e.current_chunk(),
            State::Bip32Derivations(e) => e.current_chunk(),
            State::FinalScriptSig(e) => e.current_chunk(),
            State::FinalScriptWitness(e) => e.current_chunk(),
            State::PorCommitment(e) => e.current_chunk(),
            State::Ripemd160Preimages(e) => e.current_chunk(),
            State::Sha256Preimages(e) => e.current_chunk(),
            State::Hash160Preimages(e) => e.current_chunk(),
            State::Hash256Preimages(e) => e.current_chunk(),
            State::TapKeySig(e) => e.current_chunk(),
            State::TapScriptSigs(e) => e.current_chunk(),
            State::TapScripts(e) => e.current_chunk(),
            State::TapKeyOrigins(e) => e.current_chunk(),
            State::TapInternalKey(e) => e.current_chunk(),
            State::TapMerkleRoot(e) => e.current_chunk(),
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
            State::NonWitnessUtxo(e) => e.advance().has_finished(),
            State::WitnessUtxo(e) => e.advance().has_finished(),
            State::PartialSigs(e) => e.advance().has_finished(),
            State::SighashType(e) => e.advance().has_finished(),
            State::RedeemScript(e) => e.advance().has_finished(),
            State::WitnessScript(e) => e.advance().has_finished(),
            State::Bip32Derivations(e) => e.advance().has_finished(),
            State::FinalScriptSig(e) => e.advance().has_finished(),
            State::FinalScriptWitness(e) => e.advance().has_finished(),
            State::PorCommitment(e) => e.advance().has_finished(),
            State::Ripemd160Preimages(e) => e.advance().has_finished(),
            State::Sha256Preimages(e) => e.advance().has_finished(),
            State::Hash160Preimages(e) => e.advance().has_finished(),
            State::Hash256Preimages(e) => e.advance().has_finished(),
            State::TapKeySig(e) => e.advance().has_finished(),
            State::TapScriptSigs(e) => e.advance().has_finished(),
            State::TapScripts(e) => e.advance().has_finished(),
            State::TapKeyOrigins(e) => e.advance().has_finished(),
            State::TapInternalKey(e) => e.advance().has_finished(),
            State::TapMerkleRoot(e) => e.advance().has_finished(),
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

/// Iterator that wraps each [`Input`] in an [`InputMapEncoder`].
pub(crate) struct Inputs<'e> {
    iter: core::slice::Iter<'e, crate::input::Input>,
}

impl<'e> Iterator for Inputs<'e> {
    type Item = InputMapEncoder<'e>;

    fn next(&mut self) -> Option<Self::Item> { self.iter.next().map(InputMapEncoder::new) }
}

impl<'e> From<core::slice::Iter<'e, crate::input::Input>> for Inputs<'e> {
    fn from(iter: core::slice::Iter<'e, crate::input::Input>) -> Self { Self { iter } }
}

/// Internal stages of the v0 input map decoder.
#[derive(Debug, Default)]
#[allow(clippy::large_enum_variant)]
enum InputStage {
    #[default]
    DecodingSeparator,
    DecodingKey(KeyDecoder),
    DecodingNonWitnessUtxo {
        key: Key,
        decoder: ValueDecoder<Transaction>,
    },
    DecodingWitnessUtxo {
        key: Key,
        decoder: ValueDecoder<TxOut>,
    },
    DecodingSighashType {
        key: Key,
        decoder: ValueDecoder<PsbtSighashType>,
    },
    DecodingRedeemScript {
        key: Key,
        decoder: <ScriptBuf as Decode>::Decoder,
    },
    DecodingWitnessScript {
        key: Key,
        decoder: <ScriptBuf as Decode>::Decoder,
    },
    DecodingFinalScriptSig {
        key: Key,
        decoder: <ScriptBuf as Decode>::Decoder,
    },
    DecodingFinalScriptWitness {
        key: Key,
        decoder: ValueDecoder<Witness>,
    },
    /// Decoding the Proof of Reserves commitment (BIP-127, PSBT_IN_POR_COMMITMENT = 0x09).
    DecodingPorCommitment {
        key: Key,
        decoder: <PorCommitment as PsbtDecode>::Decoder,
    },
    DecodingTapKeySig {
        key: Key,
        decoder: TaprootSignatureDecoder,
    },
    DecodingTapInternalKey {
        key: Key,
        decoder: ValueDecoder<XOnlyPublicKey>,
    },
    DecodingTapMerkleRoot {
        key: Key,
        decoder: ValueDecoder<TapNodeHash>,
    },
    DecodingPartialSig {
        key: Key,
        decoder: EcdsaSignatureDecoder,
    },
    DecodingBip32Derivation {
        key: Key,
        decoder: KeySourceDecoder,
    },
    DecodingRipemd160 {
        key: Key,
        decoder: ByteVecDecoder,
    },
    DecodingSha256 {
        key: Key,
        decoder: ByteVecDecoder,
    },
    DecodingHash160 {
        key: Key,
        decoder: ByteVecDecoder,
    },
    DecodingHash256 {
        key: Key,
        decoder: ByteVecDecoder,
    },
    DecodingTapScriptSig {
        key: Key,
        decoder: TaprootSignatureDecoder,
    },
    DecodingLeafScript {
        key: Key,
        decoder: LeafScriptDecoder,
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
        key: InputUnknownKey,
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
    Done(InputV0),
    Errored,
}

impl InputStage {
    fn from_key(key: Key) -> Result<Self, InputDecodeError> {
        match InputKeyType::from_u64(key.type_value) {
            Some(InputKeyType::NonWitnessUtxo) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingNonWitnessUtxo { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::WitnessUtxo) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingWitnessUtxo { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::SighashType) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingSighashType { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::RedeemScript) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingRedeemScript { key, decoder: Default::default() })
            }
            Some(InputKeyType::WitnessScript) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingWitnessScript { key, decoder: Default::default() })
            }
            Some(InputKeyType::FinalScriptSig) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingFinalScriptSig { key, decoder: Default::default() })
            }
            Some(InputKeyType::FinalScriptWitness) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingFinalScriptWitness { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::PorCommitment) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingPorCommitment { key, decoder: Default::default() })
            }
            Some(InputKeyType::TapKeySig) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingTapKeySig { key, decoder: TaprootSignatureDecoder::default() })
            }
            Some(InputKeyType::TapInternalKey) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingTapInternalKey { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::TapMerkleRoot) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingTapMerkleRoot { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::Ripemd160) =>
                Ok(Self::DecodingRipemd160 { key, decoder: ByteVecDecoder::new() }),
            Some(InputKeyType::Sha256) =>
                Ok(Self::DecodingSha256 { key, decoder: ByteVecDecoder::new() }),
            Some(InputKeyType::Hash160) =>
                Ok(Self::DecodingHash160 { key, decoder: ByteVecDecoder::new() }),
            Some(InputKeyType::Hash256) =>
                Ok(Self::DecodingHash256 { key, decoder: ByteVecDecoder::new() }),
            Some(InputKeyType::Proprietary) =>
                Ok(Self::DecodingProprietary { key, decoder: ByteVecDecoder::new() }),
            Some(InputKeyType::PartialSig) =>
                Ok(Self::DecodingPartialSig { key, decoder: EcdsaSignatureDecoder::default() }),
            Some(InputKeyType::Bip32Derivation) =>
                Ok(Self::DecodingBip32Derivation { key, decoder: KeySourceDecoder::default() }),
            Some(InputKeyType::TapScriptSig) =>
                Ok(Self::DecodingTapScriptSig { key, decoder: TaprootSignatureDecoder::default() }),
            Some(InputKeyType::TapLeafScript) =>
                Ok(Self::DecodingLeafScript { key, decoder: LeafScriptDecoder::default() }),
            Some(InputKeyType::TapBip32Derivation) => Ok(Self::DecodingTapBip32Derivation {
                key,
                decoder: TapKeyOriginDecoder::default(),
            }),
            #[cfg(feature = "silent-payments")]
            Some(InputKeyType::SpEcdhShare) =>
                Ok(Self::DecodingSpEcdhShare { key, decoder: ValueDecoder::default() }),
            #[cfg(feature = "silent-payments")]
            Some(InputKeyType::SpDleq) =>
                Ok(Self::DecodingSpDleqProof { key, decoder: ValueDecoder::default() }),
            Some(InputKeyType::PreviousTxid)
            | Some(InputKeyType::OutputIndex)
            | Some(InputKeyType::Sequence)
            | Some(InputKeyType::RequiredTimeLocktime)
            | Some(InputKeyType::RequiredHeightLocktime) =>
                Err(InputDecodeError::KeyDecode(KeyDecodeError::ExcludedKey {
                    key_type_value: key.type_value,
                })),
            None => {
                let key = InputUnknownKey::new(key).map_err(InputDecodeError::InvalidUnknownKey)?;
                Ok(Self::DecodingUnknown { key, decoder: ByteVecDecoder::new() })
            }
        }
    }
}

/// The portion of an [`Input`](crate::Input) carried by a v0 (BIP-174) input map.
///
/// v0 input maps do not carry `previous_txid`, `spent_output_index`, `sequence`,
/// `min_time`, or `min_height`, those come from the unsigned transaction in the
/// global map. This type holds everything the per-input map *can* contain, and is
/// promoted to a full [`Input`](crate::Input) via [`into_input`](Self::into_input).
#[derive(Debug, Clone)]
pub(crate) struct InputV0 {
    pub(crate) non_witness_utxo: Option<Transaction>,
    pub(crate) witness_utxo: Option<TxOut>,
    pub(crate) partial_sigs: BTreeMap<PublicKey, ecdsa::Signature>,
    pub(crate) sighash_type: Option<PsbtSighashType>,
    pub(crate) redeem_script: Option<ScriptBuf>,
    pub(crate) witness_script: Option<ScriptBuf>,
    pub(crate) bip32_derivations: BTreeMap<PublicKey, KeySource>,
    pub(crate) final_script_sig: Option<ScriptBuf>,
    pub(crate) final_script_witness: Option<Witness>,
    pub(crate) por_commitment: Option<PorCommitment>,
    pub(crate) ripemd160_preimages: PreimageMap<ripemd160::Hash>,
    pub(crate) sha256_preimages: PreimageMap<sha256::Hash>,
    pub(crate) hash160_preimages: PreimageMap<hash160::Hash>,
    pub(crate) hash256_preimages: PreimageMap<sha256d::Hash>,
    pub(crate) tap_key_sig: Option<taproot::Signature>,
    pub(crate) tap_script_sigs: BTreeMap<(XOnlyPublicKey, TapLeafHash), taproot::Signature>,
    pub(crate) tap_scripts: BTreeMap<ControlBlock, TapLeafScript>,
    pub(crate) tap_key_origins: BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
    pub(crate) tap_internal_key: Option<XOnlyPublicKey>,
    pub(crate) tap_merkle_root: Option<TapNodeHash>,
    #[cfg(feature = "silent-payments")]
    pub(crate) sp_ecdh_shares: BTreeMap<CompressedPublicKey, CompressedPublicKey>,
    #[cfg(feature = "silent-payments")]
    pub(crate) sp_dleq_proofs: BTreeMap<CompressedPublicKey, DleqProof>,
    pub(crate) proprietaries: BTreeMap<ProprietaryKey, Proprietary>,
    pub(crate) unknowns: BTreeMap<InputUnknownKey, Unknown>,
}

impl InputV0 {
    /// Promote this `InputV0` into a full [`Input`](crate::Input) by injecting
    /// the unsigned-transaction fields that the v0 input map does not carry.
    pub(crate) fn into_input(self, txid: Txid, vout: u32, sequence: Sequence) -> Input {
        let outpoint = OutPoint { txid, vout };
        let mut input = Input::new(&outpoint);
        input.sequence = Some(sequence);
        input.non_witness_utxo = self.non_witness_utxo;
        input.witness_utxo = self.witness_utxo;
        input.partial_sigs = self.partial_sigs;
        input.sighash_type = self.sighash_type;
        input.redeem_script = self.redeem_script;
        input.witness_script = self.witness_script;
        input.bip32_derivations = self.bip32_derivations;
        input.final_script_sig = self.final_script_sig;
        input.final_script_witness = self.final_script_witness;
        input.por_commitment = self.por_commitment;
        input.ripemd160_preimages = self.ripemd160_preimages;
        input.sha256_preimages = self.sha256_preimages;
        input.hash160_preimages = self.hash160_preimages;
        input.hash256_preimages = self.hash256_preimages;
        input.tap_key_sig = self.tap_key_sig;
        input.tap_script_sigs = self.tap_script_sigs;
        input.tap_scripts = self.tap_scripts;
        input.tap_key_origins = self.tap_key_origins;
        input.tap_internal_key = self.tap_internal_key;
        input.tap_merkle_root = self.tap_merkle_root;
        #[cfg(feature = "silent-payments")]
        {
            input.sp_ecdh_shares = self.sp_ecdh_shares;
            input.sp_dleq_proofs = self.sp_dleq_proofs;
        }
        input.proprietaries = self.proprietaries;
        input.unknowns = self.unknowns;
        input
    }
}

/// Decoder for a single v0 input map.
///
/// The decoded [`InputV0`] does not include `previous_txid`, `spent_output_index`, `sequence`,
/// `min_time`, or `min_height`, those are injected from the unsigned transaction after decoding.
/// All fields default to empty/absent, which is always meaningful because the v0 input map never
/// carries unsigned-transaction data.
#[derive(Debug, Default)]
pub(crate) struct InputMapDecoder {
    stage: InputStage,
    non_witness_utxo: Option<Transaction>,
    witness_utxo: Option<TxOut>,
    partial_sigs: BTreeMap<PublicKey, ecdsa::Signature>,
    sighash_type: Option<PsbtSighashType>,
    redeem_script: Option<ScriptBuf>,
    witness_script: Option<ScriptBuf>,
    bip32_derivations: BTreeMap<PublicKey, KeySource>,
    final_script_sig: Option<ScriptBuf>,
    final_script_witness: Option<Witness>,
    por_commitment: Option<PorCommitment>,
    ripemd160_preimages: PreimageMap<ripemd160::Hash>,
    sha256_preimages: PreimageMap<sha256::Hash>,
    hash160_preimages: PreimageMap<hash160::Hash>,
    hash256_preimages: PreimageMap<sha256d::Hash>,
    tap_key_sig: Option<taproot::Signature>,
    tap_script_sigs: BTreeMap<(XOnlyPublicKey, TapLeafHash), taproot::Signature>,
    tap_scripts: BTreeMap<ControlBlock, TapLeafScript>,
    tap_key_origins: BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
    tap_internal_key: Option<XOnlyPublicKey>,
    tap_merkle_root: Option<TapNodeHash>,
    #[cfg(feature = "silent-payments")]
    sp_ecdh_shares: BTreeMap<CompressedPublicKey, CompressedPublicKey>,
    #[cfg(feature = "silent-payments")]
    sp_dleq_proofs: BTreeMap<CompressedPublicKey, DleqProof>,
    proprietaries: BTreeMap<ProprietaryKey, Proprietary>,
    unknowns: BTreeMap<InputUnknownKey, Unknown>,
}

impl Decoder for InputMapDecoder {
    type Output = InputV0;
    type Error = InputDecodeError;

    #[allow(clippy::too_many_lines)]
    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<DecoderStatus, Self::Error> {
        if matches!(&self.stage, InputStage::Done(_)) {
            return Ok(DecoderStatus::Ready);
        }

        loop {
            if matches!(&self.stage, InputStage::DecodingSeparator) {
                match bytes.split_first() {
                    Some((&PSBT_SEPARATOR, rest)) => {
                        *bytes = rest;
                        #[cfg(feature = "silent-payments")]
                        {
                            if !self.sp_ecdh_shares.keys().eq(self.sp_dleq_proofs.keys()) {
                                return Err(InputDecodeError::SpFieldMismatch);
                            }
                        }
                        let input = InputV0 {
                            non_witness_utxo: self.non_witness_utxo.take(),
                            witness_utxo: self.witness_utxo.take(),
                            partial_sigs: core::mem::take(&mut self.partial_sigs),
                            sighash_type: self.sighash_type.take(),
                            redeem_script: self.redeem_script.take(),
                            witness_script: self.witness_script.take(),
                            bip32_derivations: core::mem::take(&mut self.bip32_derivations),
                            final_script_sig: self.final_script_sig.take(),
                            final_script_witness: self.final_script_witness.take(),
                            por_commitment: self.por_commitment.take(),
                            ripemd160_preimages: core::mem::take(&mut self.ripemd160_preimages),
                            sha256_preimages: core::mem::take(&mut self.sha256_preimages),
                            hash160_preimages: core::mem::take(&mut self.hash160_preimages),
                            hash256_preimages: core::mem::take(&mut self.hash256_preimages),
                            tap_key_sig: self.tap_key_sig.take(),
                            tap_script_sigs: core::mem::take(&mut self.tap_script_sigs),
                            tap_scripts: core::mem::take(&mut self.tap_scripts),
                            tap_key_origins: core::mem::take(&mut self.tap_key_origins),
                            tap_internal_key: self.tap_internal_key.take(),
                            tap_merkle_root: self.tap_merkle_root.take(),
                            #[cfg(feature = "silent-payments")]
                            sp_ecdh_shares: core::mem::take(&mut self.sp_ecdh_shares),
                            #[cfg(feature = "silent-payments")]
                            sp_dleq_proofs: core::mem::take(&mut self.sp_dleq_proofs),
                            proprietaries: core::mem::take(&mut self.proprietaries),
                            unknowns: core::mem::take(&mut self.unknowns),
                        };
                        self.stage = InputStage::Done(input);
                        return Ok(DecoderStatus::Ready);
                    }
                    Some((_, _)) => {
                        self.stage = InputStage::DecodingKey(KeyDecoder::default());
                    }
                    None => return Ok(DecoderStatus::NeedsMore),
                }
            }

            // Push bytes into the active stage decoder.
            let status = match &mut self.stage {
                InputStage::DecodingKey(d) =>
                    d.push_bytes(bytes).map_err(InputDecodeError::KeyDecode)?,
                InputStage::DecodingNonWitnessUtxo { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::NonWitnessUtxo)?,
                InputStage::DecodingWitnessUtxo { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::WitnessUtxo)?,
                InputStage::DecodingSighashType { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::SighashType)?,
                InputStage::DecodingRedeemScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::RedeemScript)?,
                InputStage::DecodingWitnessScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::WitnessScript)?,
                InputStage::DecodingFinalScriptSig { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::FinalScriptSig)?,
                InputStage::DecodingFinalScriptWitness { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::FinalScriptWitness)?,
                InputStage::DecodingPorCommitment { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::PorCommitment)?,
                InputStage::DecodingTapKeySig { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapKeySig)?,
                InputStage::DecodingTapInternalKey { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapInternalKey)?,
                InputStage::DecodingTapMerkleRoot { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapMerkleRoot)?,
                InputStage::DecodingPartialSig { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::PartialSig)?,
                InputStage::DecodingBip32Derivation { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Bip32Derivation)?,
                InputStage::DecodingRipemd160 { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Ripemd160Preimage)?,
                InputStage::DecodingSha256 { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Sha256Preimage)?,
                InputStage::DecodingHash160 { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Hash160Preimage)?,
                InputStage::DecodingHash256 { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Hash256Preimage)?,
                InputStage::DecodingTapScriptSig { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapScriptSig)?,
                InputStage::DecodingLeafScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::LeafScript)?,
                InputStage::DecodingTapBip32Derivation { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapBip32Derivation)?,
                InputStage::DecodingProprietary { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::ProprietaryValue)?,
                InputStage::DecodingUnknown { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::UnknownValue)?,
                #[cfg(feature = "silent-payments")]
                InputStage::DecodingSpEcdhShare { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::SpEcdh)?,
                #[cfg(feature = "silent-payments")]
                InputStage::DecodingSpDleqProof { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::SpDleq)?,
                InputStage::Done(_) => return Ok(DecoderStatus::Ready),
                InputStage::DecodingSeparator | InputStage::Errored => {
                    panic!("push_bytes in unexpected stage")
                }
            };

            if status.needs_more() {
                return Ok(DecoderStatus::NeedsMore);
            }

            let old = core::mem::replace(&mut self.stage, InputStage::Errored);
            match old {
                InputStage::DecodingKey(decoder) => {
                    let key = decoder.end().map_err(InputDecodeError::KeyDecode)?;
                    self.stage = InputStage::from_key(key)?;
                }
                InputStage::DecodingNonWitnessUtxo { key, decoder } => {
                    let tx = decoder.end().map_err(InputDecodeError::NonWitnessUtxo)?;
                    if self.non_witness_utxo.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.non_witness_utxo = Some(tx);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingWitnessUtxo { key, decoder } => {
                    let txout = decoder.end().map_err(InputDecodeError::WitnessUtxo)?;
                    if self.witness_utxo.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.witness_utxo = Some(txout);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingSighashType { key, decoder } => {
                    let st = decoder.end().map_err(InputDecodeError::SighashType)?;
                    if self.sighash_type.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.sighash_type = Some(st);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingRedeemScript { key, decoder } => {
                    let script = decoder.end().map_err(InputDecodeError::RedeemScript)?;
                    if self.redeem_script.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.redeem_script = Some(script);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingWitnessScript { key, decoder } => {
                    let script = decoder.end().map_err(InputDecodeError::WitnessScript)?;
                    if self.witness_script.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.witness_script = Some(script);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingFinalScriptSig { key, decoder } => {
                    let script = decoder.end().map_err(InputDecodeError::FinalScriptSig)?;
                    if self.final_script_sig.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.final_script_sig = Some(script);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingFinalScriptWitness { key, decoder } => {
                    let witness = decoder.end().map_err(InputDecodeError::FinalScriptWitness)?;
                    if self.final_script_witness.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.final_script_witness = Some(witness);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingPorCommitment { key, decoder } => {
                    let commitment = decoder.end().map_err(InputDecodeError::PorCommitment)?;
                    if self.por_commitment.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.por_commitment = Some(commitment);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingTapKeySig { key, decoder } => {
                    let sig = decoder.end().map_err(InputDecodeError::TapKeySig)?;
                    if self.tap_key_sig.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.tap_key_sig = Some(sig);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingTapInternalKey { key, decoder } => {
                    let xonly = decoder.end().map_err(InputDecodeError::TapInternalKey)?;
                    if self.tap_internal_key.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.tap_internal_key = Some(xonly);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingTapMerkleRoot { key, decoder } => {
                    let root = decoder.end().map_err(InputDecodeError::TapMerkleRoot)?;
                    if self.tap_merkle_root.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.tap_merkle_root = Some(root);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingPartialSig { key, decoder } => {
                    let sig = decoder.end().map_err(InputDecodeError::PartialSig)?;
                    let pk = PublicKey::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidPublicKey)?;
                    match self.partial_sigs.entry(pk) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(sig);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingBip32Derivation { key, decoder } => {
                    let ks = decoder.end().map_err(InputDecodeError::Bip32Derivation)?;
                    let pk = PublicKey::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidPublicKey)?;
                    match self.bip32_derivations.entry(pk) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(ks);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingRipemd160 { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::Ripemd160Preimage)?;
                    let hash = ripemd160::Hash::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidHash)?;
                    if self.ripemd160_preimages.contains_key(&hash) {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.ripemd160_preimages
                        .insert(hash, Preimage(value))
                        .map_err(InputDecodeError::PreimageMismatch)?;
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingSha256 { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::Sha256Preimage)?;
                    let hash = sha256::Hash::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidHash)?;
                    if self.sha256_preimages.contains_key(&hash) {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.sha256_preimages
                        .insert(hash, Preimage(value))
                        .map_err(InputDecodeError::PreimageMismatch)?;
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingHash160 { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::Hash160Preimage)?;
                    let hash = hash160::Hash::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidHash)?;
                    if self.hash160_preimages.contains_key(&hash) {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.hash160_preimages
                        .insert(hash, Preimage(value))
                        .map_err(InputDecodeError::PreimageMismatch)?;
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingHash256 { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::Hash256Preimage)?;
                    let hash = sha256d::Hash::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidHash)?;
                    if self.hash256_preimages.contains_key(&hash) {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.hash256_preimages
                        .insert(hash, Preimage(value))
                        .map_err(InputDecodeError::PreimageMismatch)?;
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingTapScriptSig { key, decoder } => {
                    let sig = decoder.end().map_err(InputDecodeError::TapScriptSig)?;
                    if key.key.len() != 64 {
                        return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(
                            key,
                        )));
                    }
                    let xonly = XOnlyPublicKey::from_slice(&key.key[..32]).map_err(|_| {
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key.clone()))
                    })?;
                    let leaf_hash = TapLeafHash::from_slice(&key.key[32..64]).map_err(|_| {
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key.clone()))
                    })?;
                    match self.tap_script_sigs.entry((xonly, leaf_hash)) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(sig);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingLeafScript { key, decoder } => {
                    let (script, ver) = decoder.end().map_err(InputDecodeError::LeafScript)?;
                    let cb = ControlBlock::decode(&key.key)
                        .map_err(|_| InputDecodeError::InvalidControlBlock)?;
                    match self.tap_scripts.entry(cb) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert((script, ver));
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingTapBip32Derivation { key, decoder } => {
                    let pair = decoder.end().map_err(InputDecodeError::TapBip32Derivation)?;
                    let xonly = XOnlyPublicKey::from_slice(&key.key).map_err(|_| {
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key.clone()))
                    })?;
                    match self.tap_key_origins.entry(xonly) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(pair);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingProprietary { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::ProprietaryValue)?;
                    let prop_key = core::convert::TryInto::<ProprietaryKey>::try_into(key)
                        .map_err(|_| {
                            InputDecodeError::KeyDecode(KeyDecodeError::InvalidProprietaryKey)
                        })?;
                    if self.proprietaries.contains_key(&prop_key) {
                        return Err(InputDecodeError::DuplicateKey(prop_key.to_key()));
                    }
                    self.proprietaries.insert(prop_key, Proprietary(value));
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::DecodingUnknown { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::UnknownValue)?;
                    if self.unknowns.contains_key(&key) {
                        return Err(InputDecodeError::DuplicateKey(key.into_key()));
                    }
                    self.unknowns.insert(key, Unknown(value));
                    self.stage = InputStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                InputStage::DecodingSpEcdhShare { key, decoder } => {
                    let share = decoder.end().map_err(InputDecodeError::SpEcdh)?;
                    let scan_key = CompressedPublicKey::from_slice(&key.key).map_err(|_| {
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key.clone()))
                    })?;
                    if self.sp_ecdh_shares.contains_key(&scan_key) {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.sp_ecdh_shares.insert(scan_key, share);
                    self.stage = InputStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                InputStage::DecodingSpDleqProof { key, decoder } => {
                    let proof = decoder.end().map_err(InputDecodeError::SpDleq)?;
                    let scan_key = CompressedPublicKey::from_slice(&key.key).map_err(|_| {
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key.clone()))
                    })?;
                    if self.sp_dleq_proofs.contains_key(&scan_key) {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.sp_dleq_proofs.insert(scan_key, proof);
                    self.stage = InputStage::DecodingSeparator;
                }
                InputStage::Done(_) => return Ok(DecoderStatus::Ready),
                InputStage::DecodingSeparator | InputStage::Errored => unreachable!(),
            }
        }
    }

    fn read_limit(&self) -> usize {
        match &self.stage {
            InputStage::DecodingKey(d) => d.read_limit(),
            InputStage::DecodingNonWitnessUtxo { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingWitnessUtxo { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingSighashType { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingFinalScriptWitness { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingTapInternalKey { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingTapMerkleRoot { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingRedeemScript { ref decoder, .. }
            | InputStage::DecodingWitnessScript { ref decoder, .. }
            | InputStage::DecodingFinalScriptSig { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingTapKeySig { ref decoder, .. }
            | InputStage::DecodingTapScriptSig { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingPartialSig { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingBip32Derivation { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingRipemd160 { ref decoder, .. }
            | InputStage::DecodingSha256 { ref decoder, .. }
            | InputStage::DecodingHash160 { ref decoder, .. }
            | InputStage::DecodingHash256 { ref decoder, .. }
            | InputStage::DecodingProprietary { ref decoder, .. }
            | InputStage::DecodingUnknown { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingPorCommitment { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingLeafScript { ref decoder, .. } => decoder.read_limit(),
            InputStage::DecodingTapBip32Derivation { ref decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            InputStage::DecodingSpEcdhShare { ref decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            InputStage::DecodingSpDleqProof { ref decoder, .. } => decoder.read_limit(),
            InputStage::Done(_) | InputStage::Errored => 0,
            InputStage::DecodingSeparator => 1,
        }
    }

    fn end(self) -> Result<InputV0, Self::Error> {
        match self.stage {
            InputStage::Done(input) => Ok(input),
            _ => Err(InputDecodeError::EarlyEnd),
        }
    }
}

pub(crate) type InputsDecoder = ExactVecDecoderWith<InputMapDecoder>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_limit_lifecycle_during_leaf_script() {
        let mut decoder = InputMapDecoder::default();
        // Valid control block: tapscript version (0xc1) + xonly pubkey.
        let xonly: [u8; 32] = bitcoin::hex::FromHex::from_hex(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap();
        let mut control_block_bytes = alloc::vec![0xc1];
        control_block_bytes.extend_from_slice(&xonly);
        decoder.stage = InputStage::DecodingLeafScript {
            key: Key { type_value: 0x15, key: control_block_bytes },
            decoder: LeafScriptDecoder::default(),
        };
        assert!(decoder.read_limit() > 0);

        // ByteVecDecoder expects <compact_size len> <bytes>.
        // InputMapDecoder also expects the separator byte (0x00) after the value.
        let mut bytes: &[u8] = &[0x01, 0xc0, 0x00];
        assert!(decoder.push_bytes(&mut bytes).unwrap().is_ready());
        assert_eq!(decoder.read_limit(), 0);
    }

    #[test]
    fn key_data_validation() {
        let cases: &[(u64, bool)] = &[
            (PSBT_IN_NON_WITNESS_UTXO, true),
            (PSBT_IN_WITNESS_UTXO, true),
            (PSBT_IN_SIGHASH_TYPE, true),
            (PSBT_IN_REDEEM_SCRIPT, true),
            (PSBT_IN_WITNESS_SCRIPT, true),
            (PSBT_IN_FINAL_SCRIPTSIG, true),
            (PSBT_IN_FINAL_SCRIPTWITNESS, true),
            (PSBT_IN_POR_COMMITMENT, true),
            (PSBT_IN_TAP_KEY_SIG, true),
            (PSBT_IN_TAP_INTERNAL_KEY, true),
            (PSBT_IN_TAP_MERKLE_ROOT, true),
            (PSBT_IN_RIPEMD160, false),
            (PSBT_IN_SHA256, false),
            (PSBT_IN_HASH160, false),
            (PSBT_IN_HASH256, false),
            (PSBT_IN_PROPRIETARY, false),
        ];
        for &(type_value, is_unkeyed) in cases {
            let key = Key { type_value, key: alloc::vec![0x42] };
            if is_unkeyed {
                assert!(
                    matches!(
                        InputStage::from_key(key).unwrap_err(),
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(_))
                    ),
                    "type {type_value:#04x} should reject non-empty key data"
                );
            } else {
                let stage = InputStage::from_key(key).unwrap();
                assert!(
                    !matches!(stage, InputStage::DecodingUnknown { .. }),
                    "type {type_value:#04x} should route to a specific stage"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "silent-payments")]
    fn decode_rejects_silent_payment_share_without_matching_proof() {
        const SCAN_A: [u8; 33] = [
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ];
        const SCAN_B: [u8; 33] = [
            0x03, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ];

        let mut bytes = alloc::vec![
            // ECDH share pair: key-length 34 | type 0x1d | scan key | value-length 33 | share.
            0x22,
            crate::consts::PSBT_IN_SP_ECDH_SHARE as u8,
        ];
        bytes.extend_from_slice(&SCAN_A);
        bytes.push(0x21);
        bytes.extend_from_slice(&SCAN_A);
        // DLEQ proof pair keyed by a different scan key: type 0x1e, value-length 64.
        bytes.extend_from_slice(&[0x22, crate::consts::PSBT_IN_SP_DLEQ as u8]);
        bytes.extend_from_slice(&SCAN_B);
        bytes.push(0x40);
        bytes.extend_from_slice(&[0x00; 64]);
        bytes.push(crate::consts::PSBT_SEPARATOR);

        let mut decoder = InputMapDecoder::default();
        let err = decoder
            .push_bytes(&mut bytes.as_slice())
            .expect_err("decoding must reject an ECDH share without a matching proof");
        assert!(matches!(err, InputDecodeError::SpFieldMismatch));
    }
}
