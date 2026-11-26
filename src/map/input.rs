// SPDX-License-Identifier: CC0-1.0

use alloc::collections::{btree_map, BTreeMap};
use alloc::vec::Vec;
use core::convert::TryFrom;
use core::fmt;

#[cfg(feature = "miniscript")]
use bitcoin::bip32::DerivationPath;
use bitcoin::bip32::KeySource;
use bitcoin::hashes::{hash160, ripemd160, sha256, sha256d, Hash};
use bitcoin::key::{PublicKey, XOnlyPublicKey};
use bitcoin::locktime::absolute;
use bitcoin::sighash::{
    EcdsaSighashType, InvalidSighashTypeError, NonStandardSighashTypeError, TapSighashType,
};
#[cfg(feature = "miniscript")]
use bitcoin::taproot::LeafVersion;
use bitcoin::taproot::{ControlBlock, TapLeafHash, TapNodeHash};
#[cfg(feature = "silent-payments")]
use bitcoin::CompressedPublicKey;
use bitcoin::{
    ecdsa, taproot, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bitcoin_consensus_encoding::{
    ArrayEncoder, ByteVecDecoder, CompactSizeEncoder, Decode, Decoder, DecoderStatus, Encoder,
    Encoder2, EncoderStatus, ExactVecDecoderWith, IterEncoder,
};
#[cfg(feature = "miniscript")]
use miniscript::descriptor::ShInner;
#[cfg(feature = "miniscript")]
use miniscript::miniscript::satisfy::{Placeholder, SchnorrSigType};
#[cfg(feature = "miniscript")]
use miniscript::plan::Plan;
#[cfg(feature = "miniscript")]
use miniscript::{BareCtx, Descriptor, Legacy, Miniscript, Segwitv0, SigType, ToPublicKey};

use super::framing::{BytesKeyValueIter, KeyValueEncoder, KeyValueIter, ValueDecoder};
use super::por_commitment::PorCommitment;
use super::required_height_lock_time::RequiredHeightLockTime;
use super::vout::{Vout, VoutEncoder};
use super::{
    Key, KeyDecoder, ProprietaryKey, ProprietaryKeyValueIter, ScriptPair, SeparatorEncoder,
    TapInternalKeyPair, UnknownKey, UnknownKeyValueIter,
};
use crate::consts::{
    PSBT_IN_BIP32_DERIVATION, PSBT_IN_FINAL_SCRIPTSIG, PSBT_IN_FINAL_SCRIPTWITNESS,
    PSBT_IN_HASH160, PSBT_IN_HASH256, PSBT_IN_NON_WITNESS_UTXO, PSBT_IN_OUTPUT_INDEX,
    PSBT_IN_PARTIAL_SIG, PSBT_IN_POR_COMMITMENT, PSBT_IN_PREVIOUS_TXID, PSBT_IN_PROPRIETARY,
    PSBT_IN_REDEEM_SCRIPT, PSBT_IN_REQUIRED_HEIGHT_LOCKTIME, PSBT_IN_REQUIRED_TIME_LOCKTIME,
    PSBT_IN_RIPEMD160, PSBT_IN_SEQUENCE, PSBT_IN_SHA256, PSBT_IN_SIGHASH_TYPE,
    PSBT_IN_TAP_BIP32_DERIVATION, PSBT_IN_TAP_INTERNAL_KEY, PSBT_IN_TAP_KEY_SIG,
    PSBT_IN_TAP_LEAF_SCRIPT, PSBT_IN_TAP_MERKLE_ROOT, PSBT_IN_TAP_SCRIPT_SIG,
    PSBT_IN_WITNESS_SCRIPT, PSBT_IN_WITNESS_UTXO,
};
#[cfg(feature = "silent-payments")]
use crate::consts::{PSBT_IN_SP_DLEQ, PSBT_IN_SP_ECDH_SHARE};
use crate::encoding::codecs::ecdsa_signature::EcdsaSignatureDecoder;
use crate::encoding::codecs::key_source::KeySourceDecoder;
use crate::encoding::codecs::leaf_script::{LeafScriptDecoder, TapLeafScript};
use crate::encoding::codecs::taproot_signature::TaprootSignatureDecoder;
use crate::encoding::{ExactLenEncoder, PsbtDecode, PsbtEncode};
use crate::error::FundingUtxoError;
#[cfg(feature = "miniscript")]
use crate::error::SignatureSource;
use crate::map::error::{InputDecodeError, InvalidUnknownKeyError, KeyDecodeError};
use crate::psbt::{OutputType, SigningAlgorithm};
use crate::sighash_type::PsbtSighashType;
#[cfg(feature = "silent-payments")]
use crate::silent_payments::DleqProof;
use crate::tap_key_origin::TapKeyOriginDecoder;
#[cfg(feature = "miniscript")]
use crate::InputError;
use crate::SignError;

/// Recognized PSBT input key types (v2, BIP-370).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub(crate) enum InputKeyType {
    NonWitnessUtxo = PSBT_IN_NON_WITNESS_UTXO,
    WitnessUtxo = PSBT_IN_WITNESS_UTXO,
    PartialSig = PSBT_IN_PARTIAL_SIG,
    SighashType = PSBT_IN_SIGHASH_TYPE,
    RedeemScript = PSBT_IN_REDEEM_SCRIPT,
    WitnessScript = PSBT_IN_WITNESS_SCRIPT,
    Bip32Derivation = PSBT_IN_BIP32_DERIVATION,
    FinalScriptSig = PSBT_IN_FINAL_SCRIPTSIG,
    FinalScriptWitness = PSBT_IN_FINAL_SCRIPTWITNESS,
    PorCommitment = PSBT_IN_POR_COMMITMENT,
    Ripemd160 = PSBT_IN_RIPEMD160,
    Sha256 = PSBT_IN_SHA256,
    Hash160 = PSBT_IN_HASH160,
    Hash256 = PSBT_IN_HASH256,
    PreviousTxid = PSBT_IN_PREVIOUS_TXID,
    OutputIndex = PSBT_IN_OUTPUT_INDEX,
    Sequence = PSBT_IN_SEQUENCE,
    RequiredTimeLocktime = PSBT_IN_REQUIRED_TIME_LOCKTIME,
    RequiredHeightLocktime = PSBT_IN_REQUIRED_HEIGHT_LOCKTIME,
    TapKeySig = PSBT_IN_TAP_KEY_SIG,
    TapScriptSig = PSBT_IN_TAP_SCRIPT_SIG,
    TapLeafScript = PSBT_IN_TAP_LEAF_SCRIPT,
    TapBip32Derivation = PSBT_IN_TAP_BIP32_DERIVATION,
    TapInternalKey = PSBT_IN_TAP_INTERNAL_KEY,
    TapMerkleRoot = PSBT_IN_TAP_MERKLE_ROOT,
    #[cfg(feature = "silent-payments")]
    SpEcdhShare = PSBT_IN_SP_ECDH_SHARE,
    #[cfg(feature = "silent-payments")]
    SpDleq = PSBT_IN_SP_DLEQ,
    Proprietary = PSBT_IN_PROPRIETARY,
}

impl InputKeyType {
    pub(crate) fn from_u64(v: u64) -> Option<Self> {
        match v {
            PSBT_IN_NON_WITNESS_UTXO => Some(Self::NonWitnessUtxo),
            PSBT_IN_WITNESS_UTXO => Some(Self::WitnessUtxo),
            PSBT_IN_PARTIAL_SIG => Some(Self::PartialSig),
            PSBT_IN_SIGHASH_TYPE => Some(Self::SighashType),
            PSBT_IN_REDEEM_SCRIPT => Some(Self::RedeemScript),
            PSBT_IN_WITNESS_SCRIPT => Some(Self::WitnessScript),
            PSBT_IN_BIP32_DERIVATION => Some(Self::Bip32Derivation),
            PSBT_IN_FINAL_SCRIPTSIG => Some(Self::FinalScriptSig),
            PSBT_IN_FINAL_SCRIPTWITNESS => Some(Self::FinalScriptWitness),
            PSBT_IN_POR_COMMITMENT => Some(Self::PorCommitment),
            PSBT_IN_RIPEMD160 => Some(Self::Ripemd160),
            PSBT_IN_SHA256 => Some(Self::Sha256),
            PSBT_IN_HASH160 => Some(Self::Hash160),
            PSBT_IN_HASH256 => Some(Self::Hash256),
            PSBT_IN_PREVIOUS_TXID => Some(Self::PreviousTxid),
            PSBT_IN_OUTPUT_INDEX => Some(Self::OutputIndex),
            PSBT_IN_SEQUENCE => Some(Self::Sequence),
            PSBT_IN_REQUIRED_TIME_LOCKTIME => Some(Self::RequiredTimeLocktime),
            PSBT_IN_REQUIRED_HEIGHT_LOCKTIME => Some(Self::RequiredHeightLocktime),
            PSBT_IN_TAP_KEY_SIG => Some(Self::TapKeySig),
            PSBT_IN_TAP_SCRIPT_SIG => Some(Self::TapScriptSig),
            PSBT_IN_TAP_LEAF_SCRIPT => Some(Self::TapLeafScript),
            PSBT_IN_TAP_BIP32_DERIVATION => Some(Self::TapBip32Derivation),
            PSBT_IN_TAP_INTERNAL_KEY => Some(Self::TapInternalKey),
            PSBT_IN_TAP_MERKLE_ROOT => Some(Self::TapMerkleRoot),
            #[cfg(feature = "silent-payments")]
            PSBT_IN_SP_ECDH_SHARE => Some(Self::SpEcdhShare),
            #[cfg(feature = "silent-payments")]
            PSBT_IN_SP_DLEQ => Some(Self::SpDleq),
            PSBT_IN_PROPRIETARY => Some(Self::Proprietary),
            _ => None,
        }
    }
}

/// A key in an input map whose type value is not recognized.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(try_from = "Key"))]
pub struct InputUnknownKey(Key);

impl TryFrom<Key> for InputUnknownKey {
    type Error = InvalidUnknownKeyError;
    fn try_from(key: Key) -> Result<Self, Self::Error> {
        if InputKeyType::from_u64(key.type_value).is_some() {
            return Err(InvalidUnknownKeyError(key.type_value));
        }
        Ok(Self(key))
    }
}

impl InputUnknownKey {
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

impl UnknownKey for InputUnknownKey {
    fn type_value(&self) -> u64 { self.0.type_value }
    fn key_data(&self) -> &[u8] { &self.0.key }
}

/// A key-value map for an input of the corresponding index in the unsigned
/// transaction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Input {
    /// The txid of the previous transaction whose output at `self.spent_output_index` is being spent.
    ///
    /// In other words, the output being spent by this `Input` is:
    ///
    ///  `OutPoint { txid: self.previous_txid, vout: self.spent_output_index }`
    pub previous_txid: Txid,
    /// The index of the output being spent in the transaction with the txid of `self.previous_txid`.
    pub spent_output_index: Vout,
    /// The sequence number of this input.
    ///
    /// If omitted, assumed to be the final sequence number ([`Sequence::MAX`]) as stated in BIP-370.
    pub sequence: Option<Sequence>,
    /// The minimum Unix timestamp that this input requires to be set as the transaction's lock time.
    min_time: Option<absolute::Time>,
    /// The minimum block height that this input requires to be set as the transaction's lock time.
    min_height: Option<RequiredHeightLockTime>,
    /// The non-witness transaction this input spends from. Should only be
    /// `Option::Some` for inputs which spend non-segwit outputs or
    /// if it is unknown whether an input spends a segwit output.
    pub non_witness_utxo: Option<Transaction>,
    /// The transaction output this input spends from. Should only be
    /// `Option::Some` for inputs which spend segwit outputs,
    /// including P2SH embedded ones.
    pub witness_utxo: Option<TxOut>,
    /// A map from public keys to their corresponding signature as would be
    /// pushed to the stack from a scriptSig or witness for a non-taproot inputs.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub partial_sigs: BTreeMap<PublicKey, ecdsa::Signature>,
    /// The sighash type to be used for this input. Signatures for this input
    /// must use the sighash type.
    pub sighash_type: Option<PsbtSighashType>,
    /// The redeem script for this input.
    pub redeem_script: Option<ScriptBuf>,
    /// The witness script for this input.
    pub witness_script: Option<ScriptBuf>,
    /// A map from public keys needed to sign this input to their corresponding
    /// master key fingerprints and derivation paths.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub bip32_derivations: BTreeMap<PublicKey, KeySource>,
    /// The finalized, fully-constructed scriptSig with signatures and any other
    /// scripts necessary for this input to pass validation.
    pub final_script_sig: Option<ScriptBuf>,
    /// The finalized, fully-constructed scriptWitness with signatures and any
    /// other scripts necessary for this input to pass validation.
    pub final_script_witness: Option<Witness>,
    /// The Proof-of-Reserves commitment message (BIP-127, PSBT_IN_POR_COMMITMENT = 0x09).
    pub por_commitment: Option<PorCommitment>,
    /// RIPEMD160 hash to preimage map.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq_byte_values"))]
    pub ripemd160_preimages: BTreeMap<ripemd160::Hash, Vec<u8>>,
    /// SHA256 hash to preimage map.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq_byte_values"))]
    pub sha256_preimages: BTreeMap<sha256::Hash, Vec<u8>>,
    /// HSAH160 hash to preimage map.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq_byte_values"))]
    pub hash160_preimages: BTreeMap<hash160::Hash, Vec<u8>>,
    /// HAS256 hash to preimage map.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq_byte_values"))]
    pub hash256_preimages: BTreeMap<sha256d::Hash, Vec<u8>>,
    /// Serialized taproot signature with sighash type for key spend.
    pub tap_key_sig: Option<taproot::Signature>,
    /// Map of `<xonlypubkey>|<leafhash>` with signature.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub tap_script_sigs: BTreeMap<(XOnlyPublicKey, TapLeafHash), taproot::Signature>,
    /// Map of Control blocks to Script version pair.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub tap_scripts: BTreeMap<ControlBlock, TapLeafScript>,
    /// Map of tap root x only keys to origin info and leaf hashes contained in it.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub tap_key_origins: BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
    /// Taproot Internal key.
    pub tap_internal_key: Option<XOnlyPublicKey>,
    /// Taproot Merkle root.
    pub tap_merkle_root: Option<TapNodeHash>,
    /// BIP-375: Map from scan public key to per-input ECDH share.
    #[cfg(feature = "silent-payments")]
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub sp_ecdh_shares: BTreeMap<CompressedPublicKey, CompressedPublicKey>,
    /// BIP-375: Map from scan public key to per-input DLEQ proof.
    #[cfg(feature = "silent-payments")]
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq"))]
    pub sp_dleq_proofs: BTreeMap<CompressedPublicKey, DleqProof>,
    /// Proprietary key-value pairs for this input.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq_byte_values"))]
    pub proprietaries: BTreeMap<ProprietaryKey, Vec<u8>>,
    /// Unknown key-value pairs for this input.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::btreemap_as_seq_byte_values"))]
    pub unknowns: BTreeMap<InputUnknownKey, Vec<u8>>,
}

impl Input {
    /// Creates a new `Input` that spends the `previous_output`.
    pub fn new(previous_output: &OutPoint) -> Self {
        Self {
            previous_txid: previous_output.txid,
            spent_output_index: Vout::from(previous_output.vout),
            sequence: None,
            min_time: None,
            min_height: None,
            non_witness_utxo: None,
            witness_utxo: None,
            partial_sigs: BTreeMap::new(),
            sighash_type: None,
            redeem_script: None,
            witness_script: None,
            bip32_derivations: BTreeMap::new(),
            final_script_sig: None,
            final_script_witness: None,
            por_commitment: None,
            ripemd160_preimages: BTreeMap::new(),
            sha256_preimages: BTreeMap::new(),
            hash160_preimages: BTreeMap::new(),
            hash256_preimages: BTreeMap::new(),
            tap_key_sig: None,
            tap_script_sigs: BTreeMap::new(),
            tap_scripts: BTreeMap::new(),
            tap_key_origins: BTreeMap::new(),
            tap_internal_key: None,
            tap_merkle_root: None,
            #[cfg(feature = "silent-payments")]
            sp_ecdh_shares: BTreeMap::new(),
            #[cfg(feature = "silent-payments")]
            sp_dleq_proofs: BTreeMap::new(),
            proprietaries: BTreeMap::new(),
            unknowns: BTreeMap::new(),
        }
    }

    /// Creates an `Input` spending `previous_output` with metadata to complete `plan`.
    ///
    /// Only writes the keys, scripts, and timelocks required by `plan`'s witness template: keys and
    /// scripts of other spending paths are not added. Placeholders whose key cannot be resolved are
    /// skipped.
    ///
    /// The absolute and relative timelock of the plan are written to the input since the
    /// finalizer's satisfier reads these per-input fields.
    #[cfg(feature = "miniscript")]
    pub fn from_plan(previous_output: &OutPoint, plan: &Plan) -> Self {
        use miniscript::DefiniteDescriptorKey;

        #[derive(Clone)]
        struct KeyOrigin {
            key: DefiniteDescriptorKey,
            key_source: KeySource,
        }

        enum SpendType {
            KeySpend { internal_key: XOnlyPublicKey },
            ScriptSpend { leaf_hash: TapLeafHash },
        }

        #[derive(Default)]
        struct TrDescriptorData {
            tap_script: Option<ScriptBuf>,
            control_block: Option<ControlBlock>,
            spend_type: Option<SpendType>,
            key_origins: BTreeMap<XOnlyPublicKey, KeySource>,
        }

        // The origin of `key` as a (fingerprint, path) pair. Raw keys have no derivation
        // paths; they record the zero fingerprint with the master path so the key is
        // still written to the derivation maps and the signer can fall back to a pubkey
        // lookup.
        fn key_origin(key: &DefiniteDescriptorKey) -> KeySource {
            let path = key.full_derivation_paths().pop().unwrap_or_else(DerivationPath::master);
            (key.master_fingerprint(), path)
        }

        let mut input = Self::new(previous_output);

        // Write the plan's timelocks so the finalizer's satisfier can check them.
        if let Some(lock_time) = plan.absolute_timelock {
            match lock_time {
                absolute::LockTime::Blocks(height) =>
                // BIP-370 cannot encode height 0 so unset field if found.
                    input.min_height = RequiredHeightLockTime::try_from(height).ok(),
                absolute::LockTime::Seconds(time) => input.min_time = Some(time),
            }
        }
        if let Some(lock_time) = plan.relative_timelock {
            input.sequence = Some(lock_time.to_sequence());
        } else if plan.absolute_timelock.is_some() {
            // CLTV requires a non-final sequence for the input; enable lock time without RBF.
            input.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);
        }

        // Map from both the ECDSA and the Schnorr hash of every descriptor key to the key and
        // its derivation source, so hash placeholders can be resolved back to keys.
        let mut hash_to_keys = BTreeMap::new();

        for key in plan.descriptor.iter_pk() {
            let origin = KeyOrigin { key: key.clone(), key_source: key_origin(&key) };
            hash_to_keys.insert(key.to_pubkeyhash(SigType::Ecdsa), origin.clone());
            hash_to_keys.insert(key.to_pubkeyhash(SigType::Schnorr), origin);
        }

        let mut data = TrDescriptorData::default();
        for item in plan.witness_template().iter() {
            match item {
                Placeholder::TapScript(script) => data.tap_script = Some(script.clone()),
                Placeholder::TapControlBlock(cb) => data.control_block = Some(cb.clone()),
                Placeholder::SchnorrSigPk(pk, schnorr_sig_type, _) => {
                    let spend_type = match schnorr_sig_type {
                        SchnorrSigType::KeySpend { .. } =>
                            SpendType::KeySpend { internal_key: pk.to_x_only_pubkey() },
                        SchnorrSigType::ScriptSpend { leaf_hash } =>
                            SpendType::ScriptSpend { leaf_hash: *leaf_hash },
                    };
                    // The first placeholder selects the spend type; every placeholder
                    // records its key origin.
                    data.spend_type.get_or_insert(spend_type);
                    data.key_origins.insert(pk.to_x_only_pubkey(), key_origin(pk));
                }
                Placeholder::SchnorrSigPkHash(pkh, tap_leaf_hash, _) => {
                    data.spend_type = Some(SpendType::ScriptSpend { leaf_hash: *tap_leaf_hash });
                    // Resolve the hashed key back to a key and record its origin so the
                    // signer discovers it.
                    if let Some(origin) = hash_to_keys.get(pkh) {
                        data.key_origins
                            .insert(origin.key.to_x_only_pubkey(), origin.key_source.clone());
                    }
                }
                Placeholder::EcdsaSigPk(pk) => {
                    input.bip32_derivations.insert(pk.to_public_key(), key_origin(pk));
                }
                // Raw taproot `pk_h` templates also contain this placeholder (pairing with
                // `SchnorrSigPkHash`), where the hash resolves to a Schnorr key: it must not
                // write an ECDSA derivation.
                Placeholder::PubkeyHash(pkh, _)
                    if !matches!(&plan.descriptor, Descriptor::Tr(_)) =>
                {
                    // Resolve the hashed key back to a key and record its origin so the
                    // signer discovers it.
                    if let Some(origin) = hash_to_keys.get(pkh) {
                        input
                            .bip32_derivations
                            .insert(origin.key.to_public_key(), origin.key_source.clone());
                    }
                }
                _ => {}
            }
        }

        match &plan.descriptor {
            Descriptor::Bare(_) | Descriptor::Pkh(_) | Descriptor::Wpkh(_) => {}
            Descriptor::Sh(sh) => match sh.as_inner() {
                ShInner::Wsh(wsh) => {
                    input.witness_script = Some(wsh.inner_script());
                    input.redeem_script = Some(wsh.inner_script().to_p2wsh());
                }
                ShInner::Wpkh(..) => input.redeem_script = Some(sh.inner_script()),
                ShInner::SortedMulti(_) | ShInner::Ms(_) =>
                    input.redeem_script = Some(sh.inner_script()),
            },
            Descriptor::Wsh(wsh) => input.witness_script = Some(wsh.inner_script()),
            Descriptor::Tr(tr) => {
                input.tap_merkle_root = tr.spend_info().merkle_root();
                let leaf_hash = match data.spend_type {
                    Some(SpendType::KeySpend { internal_key }) => {
                        input.tap_internal_key = Some(internal_key);
                        None
                    }
                    Some(SpendType::ScriptSpend { leaf_hash }) => Some(leaf_hash),
                    None => None,
                };
                for (pk, key_source) in data.key_origins {
                    // Include the planned leaf hash so the signer discovers which leaves to
                    // sign for.
                    input.tap_key_origins.insert(pk, (leaf_hash.into_iter().collect(), key_source));
                }
                if let (Some(tap_script), Some(control_block)) =
                    (data.tap_script, data.control_block)
                {
                    input.tap_scripts.insert(control_block, (tap_script, LeafVersion::TapScript));
                }
            }
        }

        input
    }

    /// Returns the [`OutputType`] of the spend utxo for this PSBT's input.
    pub fn output_type_untrusted(&self) -> Result<OutputType, SignError> {
        let utxo = self.funding_utxo_untrusted().map_err(SignError::FundingUtxo)?;
        self.output_type_from_spk(&utxo.script_pubkey)
    }

    /// Like [`output_type`](Self::output_type) but sources the spent output from
    /// [`funding_utxo`](Self::funding_utxo) (trusted).
    pub(crate) fn output_type(&self) -> Result<OutputType, SignError> {
        let utxo = self.funding_utxo().map_err(SignError::FundingUtxo)?;
        self.output_type_from_spk(&utxo.script_pubkey)
    }

    fn output_type_from_spk(&self, spk: &ScriptBuf) -> Result<OutputType, SignError> {
        // Anything that is not segwit and is not p2sh is `Bare`.
        if !(spk.is_witness_program() || spk.is_p2sh()) {
            return Ok(OutputType::Bare);
        }

        if spk.is_p2wpkh() {
            return Ok(OutputType::Wpkh);
        }

        if spk.is_p2wsh() {
            return Ok(OutputType::Wsh);
        }

        if spk.is_p2sh() {
            if self.redeem_script.as_ref().is_some_and(|s| s.is_p2wpkh()) {
                return Ok(OutputType::ShWpkh);
            }
            if self.redeem_script.as_ref().is_some_and(|s| s.is_p2wsh()) {
                return Ok(OutputType::ShWsh);
            }
            return Ok(OutputType::Sh);
        }

        if spk.is_p2tr() {
            return Ok(OutputType::Tr);
        }

        // Something is wrong with the input scriptPubkey or we do not know how to sign
        // because there has been a new softfork that we do not yet support.
        Err(SignError::UnknownOutputType)
    }

    /// Returns the algorithm used to sign this PSBT's input at `input_index`.
    pub fn signing_algorithm(&self) -> Result<SigningAlgorithm, SignError> {
        let output_type = self.output_type()?;
        Ok(output_type.signing_algorithm())
    }

    /// Creates a new finalized input.
    ///
    /// Note the `Witness` is not optional because `miniscript` returns an empty `Witness` in the
    /// case that this is a legacy input.
    ///
    /// The `final_script_sig` and `final_script_witness` should come from `miniscript`.
    #[cfg(feature = "miniscript")]
    pub(crate) fn finalize(&self, scripts: FinalScripts) -> Self {
        debug_assert!(self.has_funding_utxo());

        let (final_script_sig, final_script_witness) = match scripts {
            FinalScripts::Segwit { witness } => (None, Some(witness)),
            FinalScripts::Wrapped { script_sig, witness } => (Some(script_sig), Some(witness)),
            FinalScripts::Legacy { script_sig } => (Some(script_sig), None),
        };

        self.with_cleared_signing_material(final_script_sig, final_script_witness)
    }

    /// Returns a copy of this input with cleared signing material.
    ///
    /// The BIP-174 Input Finalizer must clear every field except the UTXO and unknown (and
    /// proprietary) fields from an input it has finalized. This applies the same clearing to an
    /// input that already carries final scripts, e.g. one merged in by a Combiner.
    #[cfg(feature = "miniscript")]
    pub(crate) fn clear_signing_material(&self) -> Self {
        debug_assert!(self.is_finalized(), "clear_signing_material requires a finalized input");
        self.with_cleared_signing_material(
            self.final_script_sig.clone(),
            self.final_script_witness.clone(),
        )
    }

    /// Builds a finalized input from the given final scripts, clearing signing material and
    /// preserving the fields the Extractor needs to reconstruct the transaction.
    #[cfg(feature = "miniscript")]
    fn with_cleared_signing_material(
        &self,
        final_script_sig: Option<ScriptBuf>,
        final_script_witness: Option<Witness>,
    ) -> Self {
        Self {
            previous_txid: self.previous_txid,
            spent_output_index: self.spent_output_index,
            non_witness_utxo: self.non_witness_utxo.clone(),
            witness_utxo: self.witness_utxo.clone(),

            final_script_sig,
            final_script_witness,

            // Preserve the fields required to reconstruct the unsigned transaction,
            // clearing them would change the transaction the Extractor produces.
            sequence: self.sequence,
            min_time: self.min_time,
            min_height: self.min_height,
            partial_sigs: BTreeMap::new(),
            sighash_type: None,
            redeem_script: None,
            witness_script: None,
            bip32_derivations: BTreeMap::new(),
            por_commitment: None,
            ripemd160_preimages: BTreeMap::new(),
            sha256_preimages: BTreeMap::new(),
            hash160_preimages: BTreeMap::new(),
            hash256_preimages: BTreeMap::new(),
            tap_key_sig: None,
            tap_script_sigs: BTreeMap::new(),
            tap_scripts: BTreeMap::new(),
            tap_key_origins: BTreeMap::new(),
            tap_internal_key: None,
            tap_merkle_root: None,
            // BIP-375 has the transaction extractor verify silent payment output
            // scripts against the ECDH shares and DLEQ proofs. The extractor runs
            // after the finalizer, so they must survive.
            #[cfg(feature = "silent-payments")]
            sp_ecdh_shares: self.sp_ecdh_shares.clone(),
            #[cfg(feature = "silent-payments")]
            sp_dleq_proofs: self.sp_dleq_proofs.clone(),
            // BIP-174: "All other data except the UTXO and unknown fields (including
            // PSBT_IN_PROPRIETARY fields the Input Finalizer does not understand) in
            // the input key-value map should be cleared from the PSBT." Retain all
            // proprietary and unknown fields.
            proprietaries: self.proprietaries.clone(),
            unknowns: self.unknowns.clone(),
        }
    }

    /// Returns the minimum required time-based lock time for this input, if set.
    ///
    /// This is the `PSBT_IN_REQUIRED_TIME_LOCKTIME` field, the minimum Unix
    /// timestamp the transaction's `nLockTime` must reach for this input to be valid.
    pub fn min_time(&self) -> Option<absolute::Time> { self.min_time }

    /// Returns the minimum required height-based lock time for this input, if set.
    ///
    /// This is the `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` field, the minimum block
    /// height the transaction's `nLockTime` must reach for this input to be valid.
    pub fn min_height(&self) -> Option<RequiredHeightLockTime> { self.min_height }

    pub(crate) fn has_lock_time(&self) -> bool {
        self.min_time.is_some() || self.min_height.is_some()
    }

    pub(crate) fn is_satisfied_with_height_based_lock_time(&self) -> bool {
        self.requires_height_based_lock_time()
            || self.min_time.is_some() && self.min_height.is_some()
            || self.min_time.is_none() && self.min_height.is_none()
    }

    pub(crate) fn requires_time_based_lock_time(&self) -> bool {
        self.min_time.is_some() && self.min_height.is_none()
    }

    pub(crate) fn requires_height_based_lock_time(&self) -> bool {
        self.min_height.is_some() && self.min_time.is_none()
    }

    /// Constructs a [`TxIn`] for this input, excluding any signature material.
    pub(crate) fn unsigned_tx_in(&self) -> TxIn {
        TxIn {
            previous_output: self.out_point(),
            script_sig: ScriptBuf::default(),
            sequence: self.sequence.unwrap_or(Sequence::MAX),
            witness: Witness::default(),
        }
    }

    /// Constructs a signed [`TxIn`] for this input.
    ///
    /// Should only be called on a finalized PSBT.
    pub(crate) fn signed_tx_in(&self) -> TxIn {
        debug_assert!(self.is_finalized());

        // Inputs spending non-witness (legacy) outputs have no final script witness, and vice
        // versa for the final script sig of witness spends (see BIP-174 "Input Finalizer").
        let script_sig = self.final_script_sig.clone().unwrap_or_default();
        let witness = self.final_script_witness.clone().unwrap_or_default();

        TxIn {
            previous_output: self.out_point(),
            script_sig,
            sequence: self.sequence.unwrap_or(Sequence::MAX),
            witness,
        }
    }

    #[cfg(feature = "miniscript")]
    pub(crate) fn has_funding_utxo(&self) -> bool { self.funding_utxo().is_ok() }

    /// Returns a reference to the funding utxo for this input.
    ///
    /// Before returning, the funding data is verified against what the signer commits to,
    /// so that a PSBT creator cannot mislead the signer:
    ///
    /// - [`FundingUtxoError::MissingUtxo`]: neither utxo form is provided.
    /// - [`FundingUtxoError::MismatchingTxid`]: the non-witness utxo does not match the
    ///   spent outpoint.
    /// - [`FundingUtxoError::MismatchingUtxos`]: both forms are provided but they describe
    ///   different outputs.
    /// - [`FundingUtxoError::UnverifiableUtxo`]: only a witness utxo is provided for a
    ///   non-P2TR spend; its claimed value and script cannot be trusted without the full
    ///   funding transaction.
    /// - [`FundingUtxoError::OutOfBounds`]: the spent output index is out of range for the
    ///   non-witness transaction.
    ///
    /// NOTE: for witness-only P2TR inputs the utxo data cannot be verified against a full
    /// transaction (the sighash commits to it, but a creator can still lie at update time,
    /// e.g. to inflate the fee). Signers should compare such funding utxos against their
    /// own UTXO set before signing.
    pub fn funding_utxo_untrusted(&self) -> Result<&TxOut, FundingUtxoError> {
        // A witness-only UTXO cannot be verified for non-P2TR inputs; the
        // non-witness UTXO is required. All other cases delegate to the trusted
        // accessor, which shares the same verification logic.
        match (&self.witness_utxo, &self.non_witness_utxo) {
            (Some(ref utxo), None) if !utxo.script_pubkey.is_p2tr() =>
                Err(FundingUtxoError::UnverifiableUtxo),
            _ => self.funding_utxo(),
        }
    }

    /// Like [`funding_utxo_untrusted`](Self::funding_utxo_untrusted) but accepts a witness-only UTXO for non-P2TR
    /// inputs, trusting the caller to have verified the amount and script out-of-band.
    ///
    /// All structural errors (`MissingUtxo`, `OutOfBounds`, `MismatchingTxid`, `MismatchingUtxos`)
    /// are still rejected; only [`FundingUtxoError::UnverifiableUtxo`] is waived.
    ///
    /// Use this only for the trusted signing path where the caller attests the UTXO data was
    /// checked against their own source.
    pub(crate) fn funding_utxo(&self) -> Result<&TxOut, FundingUtxoError> {
        match (&self.witness_utxo, &self.non_witness_utxo) {
            (_, Some(ref tx)) if tx.compute_txid() != self.previous_txid =>
                Err(FundingUtxoError::MismatchingTxid),
            (Some(ref utxo), None) => Ok(utxo),
            (Some(ref utxo), Some(ref tx)) => {
                let vout = usize::from(self.spent_output_index);
                let txout = tx
                    .output
                    .get(vout)
                    .ok_or(FundingUtxoError::OutOfBounds { vout, len: tx.output.len() })?;
                if txout != utxo {
                    Err(FundingUtxoError::MismatchingUtxos)
                } else {
                    Ok(utxo)
                }
            }
            (None, Some(ref tx)) => {
                let vout = usize::from(self.spent_output_index);
                let txout = tx
                    .output
                    .get(vout)
                    .ok_or(FundingUtxoError::OutOfBounds { vout, len: tx.output.len() })?;
                Ok(txout)
            }
            _ => Err(FundingUtxoError::MissingUtxo),
        }
    }

    /// Returns true if this input has been finalized.
    ///
    /// From BIP 174's Input Finalizer section:
    /// > If scriptSig is empty for an input, 0x07 should remain unset rather than assigned an empty
    /// > array.
    /// > Likewise, if no scriptWitness exists for an input, 0x08 should remain unset rather than
    /// > assigned an empty array.
    ///
    /// From BIP 174's Extractor section:
    /// > It checks whether all inputs have complete scriptSigs and scriptWitnesses by checking for
    /// > the presence of 0x07 Finalized scriptSig and 0x08 Finalized scriptWitness typed records.
    ///
    /// Only one of the two records is required. An input spending a legacy output has no final
    /// script witness, and an input with a final script witness may have no final script sig.
    ///
    /// An explicitly empty record, which BIP-174 forbids, does not count, matching Bitcoin
    /// Core's `PSBTInputSigned`.
    pub fn is_finalized(&self) -> bool {
        self.final_script_sig.as_ref().is_some_and(|s| !s.is_empty())
            || self.final_script_witness.as_ref().is_some_and(|w| !w.is_empty())
    }

    /// Returns true if this input carries any signature data.
    pub(crate) fn has_signature_data(&self) -> bool {
        !self.partial_sigs.is_empty()
            || self.tap_key_sig.is_some()
            || !self.tap_script_sigs.is_empty()
            || self.final_script_sig.is_some()
            || self.final_script_witness.is_some()
    }

    fn out_point(&self) -> OutPoint {
        OutPoint { txid: self.previous_txid, vout: u32::from(self.spent_output_index) }
    }

    /// Obtains the [`EcdsaSighashType`] for this input if one is specified. If no sighash type is
    /// specified, returns [`EcdsaSighashType::All`].
    ///
    /// # Errors
    ///
    /// If the `sighash_type` field is set to a non-standard ECDSA sighash value.
    pub fn ecdsa_hash_ty(&self) -> Result<EcdsaSighashType, NonStandardSighashTypeError> {
        self.sighash_type.map_or(Ok(EcdsaSighashType::All), PsbtSighashType::ecdsa_hash_ty)
    }

    /// Obtains the [`TapSighashType`] for this input if one is specified. If no sighash type is
    /// specified, returns [`TapSighashType::Default`].
    ///
    /// # Errors
    ///
    /// If the `sighash_type` field is set to an invalid Taproot sighash value.
    pub fn taproot_hash_ty(&self) -> Result<TapSighashType, InvalidSighashTypeError> {
        self.sighash_type.map_or(Ok(TapSighashType::Default), PsbtSighashType::taproot_hash_ty)
    }

    /// Returns the first signature whose sighash type differs from this input's required type.
    ///
    /// The required type is `PSBT_IN_SIGHASH_TYPE` when set. Otherwise signatures must use
    /// `SIGHASH_DEFAULT` or `SIGHASH_ALL`, so a type that does not commit to every output, such as
    /// `SIGHASH_NONE`, needs an explicit `PSBT_IN_SIGHASH_TYPE`.
    /// `SIGHASH_ALL|ANYONECANPAY` also requires an explicit `PSBT_IN_SIGHASH_TYPE`, even though it
    /// commits to every output.
    #[cfg(feature = "miniscript")]
    pub(crate) fn sighash_mismatch(&self) -> Option<(SignatureSource, PsbtSighashType)> {
        let ecdsa = self.partial_sigs.iter().map(|(pubkey, sig)| {
            (SignatureSource::Ecdsa(*pubkey), PsbtSighashType::from(sig.sighash_type))
        });
        let tap_key = self
            .tap_key_sig
            .iter()
            .map(|sig| (SignatureSource::TapKey, PsbtSighashType::from(sig.sighash_type)));
        let tap_script = self.tap_script_sigs.iter().map(|(&(key, leaf_hash), sig)| {
            (SignatureSource::TapScript(key, leaf_hash), PsbtSighashType::from(sig.sighash_type))
        });

        ecdsa.chain(tap_key).chain(tap_script).find(|&(_, got)| match self.sighash_type {
            Some(declared) => got != declared,
            None => got != PsbtSighashType::ALL && got != PsbtSighashType::from(TapSighashType::Default),
        })
    }

    /// Combines this [`Input`] with `other`.
    pub fn combine(&mut self, other: Self) -> Result<(), CombineError> {
        if self.previous_txid != other.previous_txid {
            return Err(CombineError::PreviousTxidMismatch {
                this: self.previous_txid,
                that: other.previous_txid,
            });
        }

        if self.spent_output_index != other.spent_output_index {
            return Err(CombineError::SpentOutputIndexMismatch {
                this: u32::from(self.spent_output_index),
                that: u32::from(other.spent_output_index),
            });
        }

        // A disagreement about which UTXO is being spent is never legitimate, signatures usually
        // commit to the amount and scriptPubKey of the spent output, so merging signature data
        // across PSBTs that carry conflicting UTXOs would produce invalid signatures.
        if let (Some(this), Some(that)) = (&self.witness_utxo, &other.witness_utxo) {
            if this != that {
                return Err(CombineError::WitnessUtxoMismatch {
                    this: this.clone(),
                    that: that.clone(),
                });
            }
        }
        if let (Some(this), Some(that)) = (&self.non_witness_utxo, &other.non_witness_utxo) {
            let (this, that) = (this.compute_txid(), that.compute_txid());
            if this != that {
                return Err(CombineError::NonWitnessUtxoMismatch { this, that });
            }
        }

        // `witness_utxo` and `non_witness_utxo`, once merged, must describe the same spent output
        // An out-of-bounds index is not a combine conflict, so it's ignored.
        let vout = usize::from(self.spent_output_index);
        if let (Some(witness_utxo), Some(non_witness_utxo)) =
            (&self.witness_utxo, &other.non_witness_utxo)
        {
            if let Some(non_witness_utxo) = non_witness_utxo.output.get(vout) {
                if non_witness_utxo != witness_utxo {
                    return Err(CombineError::UtxoMismatch {
                        witness: witness_utxo.clone(),
                        non_witness: non_witness_utxo.clone(),
                    });
                }
            }
        }
        if let (Some(witness_utxo), Some(non_witness_utxo)) =
            (&other.witness_utxo, &self.non_witness_utxo)
        {
            if let Some(non_witness_utxo) = non_witness_utxo.output.get(vout) {
                if non_witness_utxo != witness_utxo {
                    return Err(CombineError::UtxoMismatch {
                        witness: witness_utxo.clone(),
                        non_witness: non_witness_utxo.clone(),
                    });
                }
            }
        }

        // BIP-370 says PSBT_IN_SEQUENCE defaults to Sequence::MAX (`0xFFFFFFFF`) when omitted. So
        // an unset PSBT_IN_SEQUENCE and Sequence::MAX can be seen as semantically the same. However
        // when combining, an explicit Sequence::MAX is viewed as a decision by the user, and
        // should not be assumed to be an unset default.
        v2_combine_option!(sequence, self, other);
        v2_combine_option!(min_time, self, other);
        v2_combine_option!(min_height, self, other);
        v2_combine_option!(non_witness_utxo, self, other);
        v2_combine_option!(witness_utxo, self, other);
        v2_combine_map!(partial_sigs, self, other);
        v2_combine_option!(sighash_type, self, other);
        v2_combine_option!(redeem_script, self, other);
        v2_combine_option!(witness_script, self, other);
        v2_combine_map!(bip32_derivations, self, other);
        v2_combine_option!(final_script_sig, self, other);
        v2_combine_option!(final_script_witness, self, other);
        v2_combine_option!(por_commitment, self, other);
        v2_combine_map!(ripemd160_preimages, self, other);
        v2_combine_map!(sha256_preimages, self, other);
        v2_combine_map!(hash160_preimages, self, other);
        v2_combine_map!(hash256_preimages, self, other);
        v2_combine_option!(tap_key_sig, self, other);
        v2_combine_map!(tap_script_sigs, self, other);
        v2_combine_map!(tap_scripts, self, other);
        v2_combine_map!(tap_key_origins, self, other);
        v2_combine_option!(tap_internal_key, self, other);
        v2_combine_option!(tap_merkle_root, self, other);
        #[cfg(feature = "silent-payments")]
        v2_combine_map!(sp_ecdh_shares, self, other);
        #[cfg(feature = "silent-payments")]
        v2_combine_map!(sp_dleq_proofs, self, other);
        v2_combine_map!(proprietaries, self, other);
        v2_combine_map!(unknowns, self, other);

        Ok(())
    }

    /// Creates a descriptor from an unfinalized PSBT input.
    ///
    /// Also sanity checks that the witness script and redeem script are consistent with the script
    /// pubkey.
    /// Does *not* check signatures.
    /// Scripts failing the miniscript sanity checks, like uncompressed keys in a segwit context,
    /// cannot be finalized even though they are consensus-valid.
    #[cfg(feature = "miniscript")]
    pub(crate) fn get_descriptor(&self) -> Result<Descriptor<bitcoin::PublicKey>, InputError> {
        // Use BIP32 Derivation to get set of all possible keys.
        let map: BTreeMap<hash160::Hash, bitcoin::PublicKey> = self
            .bip32_derivations
            .keys()
            .map(|key| (key.pubkey_hash().to_raw_hash(), *key))
            .collect();

        // Figure out Scriptpubkey
        let script_pubkey = &self.funding_utxo().expect("guaranteed by Finalizer").script_pubkey;

        // 1. `PK`: creates a `Pk` descriptor(does not check if partial sig is given)
        if script_pubkey.is_p2pk() {
            let script_pubkey_len = script_pubkey.len();
            let pk_bytes = &script_pubkey.to_bytes();
            match bitcoin::PublicKey::from_slice(&pk_bytes[1..script_pubkey_len - 1]) {
                Ok(pk) => Ok(Descriptor::new_pk(pk)),
                Err(e) => Err(InputError::KeyErr(e)),
            }
        } else if script_pubkey.is_p2pkh() {
            // 2. `Pkh`: creates a `PkH` descriptor if partial_sigs has the corresponding pk
            let (pk, _) = self
                .partial_sigs
                .iter()
                .find(|&(pk, _sig)| script_pubkey.as_bytes()[3..23] == pk.pubkey_hash()[..])
                .ok_or(InputError::MissingPubkey)?;
            Descriptor::new_pkh(*pk).map_err(InputError::MiniscriptError)
        } else if script_pubkey.is_p2wpkh() {
            // 3. `Wpkh`: creates a `wpkh` descriptor if the partial sig has corresponding pk.
            let (pk, _) = self
                .partial_sigs
                .iter()
                .find(|&(pk, _)| {
                    bitcoin::key::CompressedPublicKey::try_from(*pk)
                        .map(|compressed| {
                            compressed.pubkey_hash()[..] == script_pubkey.as_bytes()[2..22]
                        })
                        .unwrap_or(false)
                })
                .ok_or(InputError::MissingPubkey)?;
            Descriptor::new_wpkh(*pk).map_err(InputError::MiniscriptError)
        } else if script_pubkey.is_p2wsh() {
            // 4. `Wsh`: creates a `Wsh` descriptor
            if self.redeem_script.is_some() {
                return Err(InputError::NonEmptyRedeemScript);
            }
            if let Some(ref witness_script) = self.witness_script {
                if witness_script.to_p2wsh() != *script_pubkey {
                    return Err(InputError::InvalidWitnessScript {
                        witness_script: witness_script.clone(),
                        p2wsh_expected: script_pubkey.clone(),
                    });
                }
                let ms =
                    Miniscript::<bitcoin::PublicKey, Segwitv0>::decode_consensus(witness_script)
                        .map_err(InputError::MiniscriptError)?;
                Ok(Descriptor::new_wsh(ms.substitute_raw_pkh(&map))
                    .map_err(InputError::MiniscriptError)?)
            } else {
                Err(InputError::MissingWitnessScript)
            }
        } else if script_pubkey.is_p2sh() {
            match self.redeem_script {
                None => Err(InputError::MissingRedeemScript),
                Some(ref redeem_script) => {
                    if redeem_script.to_p2sh() != *script_pubkey {
                        return Err(InputError::InvalidRedeemScript {
                            redeem: redeem_script.clone(),
                            p2sh_expected: script_pubkey.clone(),
                        });
                    }
                    if redeem_script.is_p2wsh() {
                        // 5. `ShWsh` case
                        if let Some(ref witness_script) = self.witness_script {
                            if witness_script.to_p2wsh() != *redeem_script {
                                return Err(InputError::InvalidWitnessScript {
                                    witness_script: witness_script.clone(),
                                    p2wsh_expected: redeem_script.clone(),
                                });
                            }
                            let ms = Miniscript::<bitcoin::PublicKey, Segwitv0>::decode_consensus(
                                witness_script,
                            )
                            .map_err(InputError::MiniscriptError)?;
                            Ok(Descriptor::new_sh_wsh(ms.substitute_raw_pkh(&map))
                                .map_err(InputError::MiniscriptError)?)
                        } else {
                            Err(InputError::MissingWitnessScript)
                        }
                    } else if redeem_script.is_p2wpkh() {
                        // 6. `ShWpkh` case
                        let (pk, _) = self
                            .partial_sigs
                            .iter()
                            .find(|&(&pk, _sig)| {
                                bitcoin::key::CompressedPublicKey::try_from(pk)
                                    .map(|compressed| {
                                        compressed.pubkey_hash()[..]
                                            == redeem_script.as_bytes()[2..22]
                                    })
                                    .unwrap_or(false)
                            })
                            .ok_or(InputError::MissingPubkey)?;
                        Ok(Descriptor::new_sh_wpkh(*pk).map_err(InputError::MiniscriptError)?)
                    } else {
                        //7. regular p2sh
                        if self.witness_script.is_some() {
                            return Err(InputError::NonEmptyWitnessScript);
                        }
                        if let Some(ref redeem_script) = self.redeem_script {
                            let ms = Miniscript::<bitcoin::PublicKey, Legacy>::decode_consensus(
                                redeem_script,
                            )
                            .map_err(InputError::MiniscriptError)?;
                            Ok(Descriptor::new_sh(ms).map_err(InputError::MiniscriptError)?)
                        } else {
                            Err(InputError::MissingWitnessScript)
                        }
                    }
                }
            }
        } else {
            // 8. Bare case
            if self.witness_script.is_some() {
                return Err(InputError::NonEmptyWitnessScript);
            }
            if self.redeem_script.is_some() {
                return Err(InputError::NonEmptyRedeemScript);
            }
            let ms = Miniscript::<bitcoin::PublicKey, BareCtx>::decode_consensus(script_pubkey)
                .map_err(InputError::MiniscriptError)?;
            Ok(Descriptor::new_bare(ms.substitute_raw_pkh(&map))
                .map_err(InputError::MiniscriptError)?)
        }
    }
}

/// Decoder for a single PSBT input map.
///
/// Incrementally decodes `<keypair>* <PSBT_SEPARATOR>`.
#[derive(Debug, Default)]
pub struct InputDecoder {
    stage: DecoderStage,
    previous_txid: Option<Txid>,
    spent_output_index: Option<Vout>,
    sequence: Option<Sequence>,
    min_time: Option<absolute::Time>,
    min_height: Option<RequiredHeightLockTime>,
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
    ripemd160_preimages: BTreeMap<ripemd160::Hash, Vec<u8>>,
    sha256_preimages: BTreeMap<sha256::Hash, Vec<u8>>,
    hash160_preimages: BTreeMap<hash160::Hash, Vec<u8>>,
    hash256_preimages: BTreeMap<sha256d::Hash, Vec<u8>>,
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
    proprietaries: BTreeMap<ProprietaryKey, Vec<u8>>,
    unknowns: BTreeMap<InputUnknownKey, Vec<u8>>,
}

#[derive(Debug, Default)]
#[allow(clippy::large_enum_variant)]
enum DecoderStage {
    #[default]
    DecodingSeparator,
    DecodingKey(KeyDecoder),
    /// Decoding the previous txid.
    DecodingPreviousTxid {
        key: Key,
        decoder: ValueDecoder<Txid>,
    },
    /// Decoding the spent output index.
    DecodingOutputIndex {
        key: Key,
        decoder: ValueDecoder<Vout>,
    },
    /// Decoding a sequence value.
    DecodingSequence {
        key: Key,
        decoder: ValueDecoder<Sequence>,
    },
    /// Decoding a minimum time locktime value.
    DecodingMinTime {
        key: Key,
        decoder: ValueDecoder<absolute::Time>,
    },
    /// Decoding a minimum height locktime value.
    DecodingMinHeight {
        key: Key,
        decoder: ValueDecoder<RequiredHeightLockTime>,
    },
    /// Decoding a non-witness UTXO (full transaction).
    DecodingNonWitnessUtxo {
        key: Key,
        decoder: ValueDecoder<Transaction>,
    },
    /// Decoding a witness UTXO (TxOut).
    DecodingWitnessUtxo {
        key: Key,
        decoder: ValueDecoder<TxOut>,
    },
    /// Decoding a sighash type.
    DecodingSighashType {
        key: Key,
        decoder: ValueDecoder<PsbtSighashType>,
    },
    /// Decoding a redeem script.
    DecodingRedeemScript {
        key: Key,
        decoder: <ScriptBuf as Decode>::Decoder,
    },
    /// Decoding a witness script.
    DecodingWitnessScript {
        key: Key,
        decoder: <ScriptBuf as Decode>::Decoder,
    },
    /// Decoding a final scriptSig.
    DecodingFinalScriptSig {
        key: Key,
        decoder: <ScriptBuf as Decode>::Decoder,
    },
    /// Decoding a final scriptWitness.
    DecodingFinalScriptWitness {
        key: Key,
        decoder: ValueDecoder<Witness>,
    },
    /// Decoding the Proof of Reserves commitment (BIP-127).
    DecodingPorCommitment {
        key: Key,
        decoder: <PorCommitment as PsbtDecode>::Decoder,
    },
    /// Decoding a taproot key spend signature.
    DecodingTapKeySig {
        key: Key,
        decoder: TaprootSignatureDecoder,
    },
    /// Decoding a taproot internal key.
    DecodingTapInternalKey {
        key: Key,
        decoder: ValueDecoder<XOnlyPublicKey>,
    },
    /// Decoding a taproot merkle root.
    DecodingTapMerkleRoot {
        key: Key,
        decoder: ValueDecoder<TapNodeHash>,
    },
    /// Decoding a partial signature.
    DecodingPartialSig {
        key: Key,
        decoder: EcdsaSignatureDecoder,
    },
    /// Decoding a BIP32 derivation.
    DecodingBip32Derivation {
        key: Key,
        decoder: KeySourceDecoder,
    },
    /// Decoding a RIPEMD160 preimage.
    DecodingRipemd160 {
        key: Key,
        decoder: ByteVecDecoder,
    },
    /// Decoding a SHA256 preimage.
    DecodingSha256 {
        key: Key,
        decoder: ByteVecDecoder,
    },
    /// Decoding a HASH160 preimage.
    DecodingHash160 {
        key: Key,
        decoder: ByteVecDecoder,
    },
    /// Decoding a HASH256 preimage.
    DecodingHash256 {
        key: Key,
        decoder: ByteVecDecoder,
    },
    /// Decoding a taproot script signature.
    DecodingTapScriptSig {
        key: Key,
        decoder: TaprootSignatureDecoder,
    },
    /// Decoding a taproot leaf script.
    DecodingLeafScript {
        key: Key,
        decoder: LeafScriptDecoder,
    },
    /// Decoding a taproot BIP32 derivation.
    DecodingTapBip32Derivation {
        key: Key,
        decoder: TapKeyOriginDecoder,
    },
    /// Decoding a proprietary value.
    DecodingProprietary {
        key: Key,
        decoder: ByteVecDecoder,
    },
    /// Decoding an unknown value.
    DecodingUnknown {
        key: InputUnknownKey,
        decoder: ByteVecDecoder,
    },
    #[cfg(feature = "silent-payments")]
    /// Decoding an ECDH share for silent payments.
    DecodingSpEcdhShare {
        key: Key,
        decoder: ValueDecoder<CompressedPublicKey>,
    },
    #[cfg(feature = "silent-payments")]
    /// Decoding a DLEQ proof for silent payments.
    DecodingSpDleqProof {
        key: Key,
        decoder: ValueDecoder<DleqProof>,
    },
    /// The end-of-map separator has been reached.
    Done(Input),
    /// The decoder has entered a non-recoverable error state.
    Errored,
}

impl DecoderStage {
    /// Select the appropriate value-decoding stage based on the decoded key.
    fn from_key(key: Key) -> Result<Self, InputDecodeError> {
        match InputKeyType::from_u64(key.type_value) {
            Some(InputKeyType::PreviousTxid) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingPreviousTxid { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::OutputIndex) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingOutputIndex { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::Sequence) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingSequence { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::RequiredTimeLocktime) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingMinTime { key, decoder: ValueDecoder::default() })
            }
            Some(InputKeyType::RequiredHeightLocktime) => {
                if !key.key.is_empty() {
                    return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key)));
                }
                Ok(Self::DecodingMinHeight { key, decoder: ValueDecoder::default() })
            }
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
            Some(InputKeyType::PartialSig) =>
                Ok(Self::DecodingPartialSig { key, decoder: EcdsaSignatureDecoder::default() }),
            Some(InputKeyType::Bip32Derivation) =>
                Ok(Self::DecodingBip32Derivation { key, decoder: KeySourceDecoder::default() }),
            Some(InputKeyType::Ripemd160) =>
                Ok(Self::DecodingRipemd160 { key, decoder: ByteVecDecoder::new() }),
            Some(InputKeyType::Sha256) =>
                Ok(Self::DecodingSha256 { key, decoder: ByteVecDecoder::new() }),
            Some(InputKeyType::Hash160) =>
                Ok(Self::DecodingHash160 { key, decoder: ByteVecDecoder::new() }),
            Some(InputKeyType::Hash256) =>
                Ok(Self::DecodingHash256 { key, decoder: ByteVecDecoder::new() }),
            Some(InputKeyType::TapScriptSig) =>
                Ok(Self::DecodingTapScriptSig { key, decoder: TaprootSignatureDecoder::default() }),
            Some(InputKeyType::TapLeafScript) =>
                Ok(Self::DecodingLeafScript { key, decoder: LeafScriptDecoder::default() }),
            Some(InputKeyType::TapBip32Derivation) => Ok(Self::DecodingTapBip32Derivation {
                key,
                decoder: TapKeyOriginDecoder::default(),
            }),
            Some(InputKeyType::Proprietary) =>
                Ok(Self::DecodingProprietary { key, decoder: ByteVecDecoder::new() }),
            #[cfg(feature = "silent-payments")]
            Some(InputKeyType::SpEcdhShare) =>
                Ok(Self::DecodingSpEcdhShare { key, decoder: ValueDecoder::default() }),
            #[cfg(feature = "silent-payments")]
            Some(InputKeyType::SpDleq) =>
                Ok(Self::DecodingSpDleqProof { key, decoder: ValueDecoder::default() }),
            None => {
                let key = InputUnknownKey::new(key).map_err(InputDecodeError::InvalidUnknownKey)?;
                Ok(Self::DecodingUnknown { key, decoder: ByteVecDecoder::new() })
            }
        }
    }
}

impl crate::encoding::PsbtDecode for Input {
    type Decoder = InputDecoder;
}

impl Decoder for InputDecoder {
    type Output = Input;
    type Error = InputDecodeError;

    #[allow(clippy::too_many_lines)] // State machine.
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
                        let previous_txid = self
                            .previous_txid
                            .take()
                            .ok_or(InputDecodeError::MissingPreviousTxid)?;
                        let spent_output_index = self
                            .spent_output_index
                            .take()
                            .ok_or(InputDecodeError::MissingSpentOutputIndex)?;
                        #[cfg(feature = "silent-payments")]
                        {
                            let has_ecdh = !self.sp_ecdh_shares.is_empty();
                            let has_dleq = !self.sp_dleq_proofs.is_empty();
                            if has_ecdh != has_dleq {
                                return Err(InputDecodeError::SpFieldMismatch);
                            }
                        }
                        self.stage = DecoderStage::Done(Input {
                            previous_txid,
                            spent_output_index,
                            sequence: self.sequence.take(),
                            min_time: self.min_time.take(),
                            min_height: self.min_height.take(),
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
                        });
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
                    d.push_bytes(bytes).map_err(InputDecodeError::KeyDecode)?,
                DecoderStage::DecodingPreviousTxid { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::PreviousTxid)?,
                DecoderStage::DecodingTapInternalKey { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapInternalKey)?,
                DecoderStage::DecodingTapMerkleRoot { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapMerkleRoot)?,
                DecoderStage::DecodingOutputIndex { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::OutputIndex)?,
                DecoderStage::DecodingSighashType { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::SighashType)?,
                DecoderStage::DecodingSequence { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Sequence)?,
                DecoderStage::DecodingMinTime { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::MinTime)?,
                DecoderStage::DecodingMinHeight { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::MinHeight)?,
                DecoderStage::DecodingNonWitnessUtxo { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::NonWitnessUtxo)?,
                DecoderStage::DecodingWitnessUtxo { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::WitnessUtxo)?,
                DecoderStage::DecodingFinalScriptWitness { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::FinalScriptWitness)?,
                DecoderStage::DecodingPorCommitment { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::PorCommitment)?,
                DecoderStage::DecodingRedeemScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::RedeemScript)?,
                DecoderStage::DecodingWitnessScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::WitnessScript)?,
                DecoderStage::DecodingFinalScriptSig { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::FinalScriptSig)?,
                DecoderStage::DecodingTapKeySig { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapKeySig)?,
                DecoderStage::DecodingPartialSig { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::PartialSig)?,
                DecoderStage::DecodingBip32Derivation { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Bip32Derivation)?,
                DecoderStage::DecodingTapBip32Derivation { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapBip32Derivation)?,
                DecoderStage::DecodingRipemd160 { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Ripemd160Preimage)?,
                DecoderStage::DecodingSha256 { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Sha256Preimage)?,
                DecoderStage::DecodingHash160 { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Hash160Preimage)?,
                DecoderStage::DecodingHash256 { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::Hash256Preimage)?,
                DecoderStage::DecodingTapScriptSig { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::TapScriptSig)?,
                DecoderStage::DecodingLeafScript { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::LeafScript)?,
                DecoderStage::DecodingProprietary { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::ProprietaryValue)?,
                DecoderStage::DecodingUnknown { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::UnknownValue)?,
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpEcdhShare { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::SpEcdh)?,
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpDleqProof { ref mut decoder, .. } =>
                    decoder.push_bytes(bytes).map_err(InputDecodeError::SpDleq)?,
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
                    let key = decoder.end().map_err(InputDecodeError::KeyDecode)?;
                    self.stage = DecoderStage::from_key(key)?;
                }
                DecoderStage::DecodingPreviousTxid { key, decoder } => {
                    let txid = decoder.end().map_err(InputDecodeError::PreviousTxid)?;
                    if self.previous_txid.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.previous_txid = Some(txid);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingOutputIndex { key, decoder } => {
                    let vout = decoder.end().map_err(InputDecodeError::OutputIndex)?;
                    if self.spent_output_index.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.spent_output_index = Some(vout);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingSequence { key, decoder } => {
                    let seq = decoder.end().map_err(InputDecodeError::Sequence)?;
                    if self.sequence.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.sequence = Some(seq);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingMinTime { key, decoder } => {
                    let min_time = decoder.end().map_err(InputDecodeError::MinTime)?;
                    if self.min_time.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.min_time = Some(min_time);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingMinHeight { key, decoder } => {
                    let min_height = decoder.end().map_err(InputDecodeError::MinHeight)?;
                    if self.min_height.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.min_height = Some(min_height);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingNonWitnessUtxo { key, decoder } => {
                    let tx = decoder.end().map_err(InputDecodeError::NonWitnessUtxo)?;
                    if self.non_witness_utxo.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.non_witness_utxo = Some(tx);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingWitnessUtxo { key, decoder } => {
                    let txout = decoder.end().map_err(InputDecodeError::WitnessUtxo)?;
                    if self.witness_utxo.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.witness_utxo = Some(txout);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingSighashType { key, decoder } => {
                    let st = decoder.end().map_err(InputDecodeError::SighashType)?;
                    if self.sighash_type.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.sighash_type = Some(st);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingRedeemScript { key, decoder } => {
                    let script = decoder.end().map_err(InputDecodeError::RedeemScript)?;
                    if self.redeem_script.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.redeem_script = Some(script);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingWitnessScript { key, decoder } => {
                    let script = decoder.end().map_err(InputDecodeError::WitnessScript)?;
                    if self.witness_script.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.witness_script = Some(script);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingFinalScriptSig { key, decoder } => {
                    let script = decoder.end().map_err(InputDecodeError::FinalScriptSig)?;
                    if self.final_script_sig.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.final_script_sig = Some(script);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingFinalScriptWitness { key, decoder } => {
                    let witness = decoder.end().map_err(InputDecodeError::FinalScriptWitness)?;
                    if self.final_script_witness.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.final_script_witness = Some(witness);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingPorCommitment { key, decoder } => {
                    let commitment = decoder.end().map_err(InputDecodeError::PorCommitment)?;
                    if self.por_commitment.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.por_commitment = Some(commitment);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTapKeySig { key, decoder } => {
                    let sig = decoder.end().map_err(InputDecodeError::TapKeySig)?;
                    if self.tap_key_sig.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.tap_key_sig = Some(sig);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTapInternalKey { key, decoder } => {
                    let xonly = decoder.end().map_err(InputDecodeError::TapInternalKey)?;
                    if self.tap_internal_key.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.tap_internal_key = Some(xonly);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTapMerkleRoot { key, decoder } => {
                    let root = decoder.end().map_err(InputDecodeError::TapMerkleRoot)?;
                    if self.tap_merkle_root.is_some() {
                        return Err(InputDecodeError::DuplicateKey(key));
                    }
                    self.tap_merkle_root = Some(root);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingPartialSig { key, decoder } => {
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
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingBip32Derivation { key, decoder } => {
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
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingRipemd160 { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::Ripemd160Preimage)?;
                    let hash = ripemd160::Hash::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidHash)?;
                    match self.ripemd160_preimages.entry(hash) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(value);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingSha256 { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::Sha256Preimage)?;
                    let hash = sha256::Hash::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidHash)?;
                    match self.sha256_preimages.entry(hash) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(value);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingHash160 { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::Hash160Preimage)?;
                    let hash = hash160::Hash::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidHash)?;
                    match self.hash160_preimages.entry(hash) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(value);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingHash256 { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::Hash256Preimage)?;
                    let hash = sha256d::Hash::from_slice(&key.key)
                        .map_err(InputDecodeError::InvalidHash)?;
                    match self.hash256_preimages.entry(hash) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(value);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTapScriptSig { key, decoder } => {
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
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingLeafScript { key, decoder } => {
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
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingTapBip32Derivation { key, decoder } => {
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
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingProprietary { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::ProprietaryValue)?;
                    let pk = ProprietaryKey::try_from(key.clone()).map_err(|_| {
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidProprietaryKey)
                    })?;
                    match self.proprietaries.entry(pk) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(value);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::DecodingUnknown { key, decoder } => {
                    let value = decoder.end().map_err(InputDecodeError::UnknownValue)?;
                    if self.unknowns.contains_key(&key) {
                        return Err(InputDecodeError::DuplicateKey(key.into_key()));
                    }
                    self.unknowns.insert(key, value);
                    self.stage = DecoderStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpEcdhShare { key, decoder } => {
                    let share = decoder.end().map_err(InputDecodeError::SpEcdh)?;
                    if key.key.is_empty() {
                        return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(
                            key,
                        )));
                    }
                    let scan_key = CompressedPublicKey::from_slice(&key.key).map_err(|_| {
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key.clone()))
                    })?;
                    match self.sp_ecdh_shares.entry(scan_key) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(share);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                #[cfg(feature = "silent-payments")]
                DecoderStage::DecodingSpDleqProof { key, decoder } => {
                    let proof = decoder.end().map_err(InputDecodeError::SpDleq)?;
                    if key.key.is_empty() {
                        return Err(InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(
                            key,
                        )));
                    }
                    let scan_key = CompressedPublicKey::from_slice(&key.key).map_err(|_| {
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(key.clone()))
                    })?;
                    match self.sp_dleq_proofs.entry(scan_key) {
                        btree_map::Entry::Vacant(e) => {
                            e.insert(proof);
                        }
                        btree_map::Entry::Occupied(_) =>
                            return Err(InputDecodeError::DuplicateKey(key)),
                    }
                    self.stage = DecoderStage::DecodingSeparator;
                }
                DecoderStage::Done(input) => {
                    self.stage = DecoderStage::Done(input);
                    return Ok(DecoderStatus::Ready);
                }
                DecoderStage::Errored => unreachable!(),
                DecoderStage::DecodingSeparator => unreachable!(),
            }
        }
    }

    fn end(self) -> Result<Input, Self::Error> {
        match self.stage {
            DecoderStage::Done(input) => {
                if let Some(ref tx) = input.non_witness_utxo {
                    let txid = tx.compute_txid();
                    if txid != input.previous_txid {
                        return Err(InputDecodeError::IncorrectNonWitnessUtxo {
                            previous_txid: input.previous_txid,
                            non_witness_utxo_txid: txid,
                        });
                    }
                }
                Ok(input)
            }
            _ => Err(InputDecodeError::EarlyEnd),
        }
    }

    fn read_limit(&self) -> usize {
        match &self.stage {
            DecoderStage::DecodingSeparator => 1,
            DecoderStage::DecodingKey(d) => d.read_limit(),
            DecoderStage::DecodingPreviousTxid { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingTapInternalKey { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingTapMerkleRoot { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingOutputIndex { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingSighashType { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingSequence { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingMinTime { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingMinHeight { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingNonWitnessUtxo { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingWitnessUtxo { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingFinalScriptWitness { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingRedeemScript { decoder, .. }
            | DecoderStage::DecodingWitnessScript { decoder, .. }
            | DecoderStage::DecodingFinalScriptSig { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingTapKeySig { decoder, .. }
            | DecoderStage::DecodingTapScriptSig { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingPartialSig { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingBip32Derivation { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingTapBip32Derivation { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingRipemd160 { decoder, .. }
            | DecoderStage::DecodingSha256 { decoder, .. }
            | DecoderStage::DecodingHash160 { decoder, .. }
            | DecoderStage::DecodingHash256 { decoder, .. }
            | DecoderStage::DecodingProprietary { decoder, .. }
            | DecoderStage::DecodingUnknown { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingPorCommitment { decoder, .. } => decoder.read_limit(),
            DecoderStage::DecodingLeafScript { decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            DecoderStage::DecodingSpEcdhShare { decoder, .. } => decoder.read_limit(),
            #[cfg(feature = "silent-payments")]
            DecoderStage::DecodingSpDleqProof { decoder, .. } => decoder.read_limit(),
            DecoderStage::Done(_) | DecoderStage::Errored => 0,
        }
    }
}

/// Decodes a sequence of input maps, one per input.
pub(crate) type InputsDecoder = ExactVecDecoderWith<InputDecoder>;

/// State of the input map encoder, one key-value pair per variant.
enum EncoderState<'e> {
    PreviousTxid(PreviousTxidPair<'e>),
    OutputIndex(OutputIndexPair<'e>),
    Sequence(SequencePair<'e>),
    MinTime(MinTimePair<'e>),
    MinHeight(MinHeightPair<'e>),
    NonWitnessUtxo(NonWitnessUtxoPair<'e>),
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
    #[cfg(feature = "silent-payments")]
    Ecdh(IterEncoder<EcdhPairIter<'e>>),
    #[cfg(feature = "silent-payments")]
    Dleq(IterEncoder<DleqPairIter<'e>>),
    Proprietaries(IterEncoder<ProprietaryKeyValueIter<'e>>),
    Unknowns(IterEncoder<UnknownKeyValueIter<'e, InputUnknownKey>>),
    Separator(SeparatorEncoder),
}

/// Encoder for a PSBT input map.
///
/// Walks the map's fields in canonical order without materializing raw `Pair` buffers.
pub struct InputMapEncoder<'e> {
    input: &'e Input,
    state: EncoderState<'e>,
}

impl<'e> InputMapEncoder<'e> {
    fn new(input: &'e Input) -> Self {
        let state = EncoderState::PreviousTxid(KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_IN_PREVIOUS_TXID),
            input.previous_txid.psbt_encoder(),
        ));
        Self { input, state }
    }

    /// Constructs the next state in field order after the current one, if any.
    fn next_state(&self) -> Option<EncoderState<'e>> {
        match &self.state {
            EncoderState::PreviousTxid(_) =>
                Some(EncoderState::OutputIndex(self.output_index_pair())),
            EncoderState::OutputIndex(_) => self.sequence_state(),
            EncoderState::Sequence(_) => self.min_time_state(),
            EncoderState::MinTime(_) => self.min_height_state(),
            EncoderState::MinHeight(_) => self.non_witness_utxo_state(),
            EncoderState::NonWitnessUtxo(_) => self.witness_utxo_state(),
            EncoderState::WitnessUtxo(_) => Some(self.partial_sigs_state()),
            EncoderState::PartialSigs(_) => self.sighash_type_state(),
            EncoderState::SighashType(_) => self.redeem_script_state(),
            EncoderState::RedeemScript(_) => self.witness_script_state(),
            EncoderState::WitnessScript(_) => Some(self.bip32_derivations_state()),
            EncoderState::Bip32Derivations(_) => self.final_script_sig_state(),
            EncoderState::FinalScriptSig(_) => self.final_script_witness_state(),
            EncoderState::FinalScriptWitness(_) => self.por_commitment_state(),
            EncoderState::PorCommitment(_) => Some(self.ripemd160_state()),
            EncoderState::Ripemd160Preimages(_) => Some(self.sha256_state()),
            EncoderState::Sha256Preimages(_) => Some(self.hash160_state()),
            EncoderState::Hash160Preimages(_) => Some(self.hash256_state()),
            EncoderState::Hash256Preimages(_) => self.tap_key_sig_state(),
            EncoderState::TapKeySig(_) => Some(self.tap_script_sigs_state()),
            EncoderState::TapScriptSigs(_) => Some(self.tap_scripts_state()),
            EncoderState::TapScripts(_) => Some(self.tap_key_origins_state()),
            EncoderState::TapKeyOrigins(_) => self.tap_internal_key_state(),
            EncoderState::TapInternalKey(_) => self.tap_merkle_root_state(),
            EncoderState::TapMerkleRoot(_) => self.first_collection_after_tap_merkle_root(),
            #[cfg(feature = "silent-payments")]
            EncoderState::Ecdh(_) => Some(self.dleq_state()),
            #[cfg(feature = "silent-payments")]
            EncoderState::Dleq(_) => Some(self.proprietaries_state()),
            EncoderState::Proprietaries(_) => Some(self.unknowns_state()),
            EncoderState::Unknowns(_) => Some(EncoderState::Separator(SeparatorEncoder::new())),
            EncoderState::Separator(_) => None,
        }
    }

    fn first_collection_after_tap_merkle_root(&self) -> Option<EncoderState<'e>> {
        #[cfg(feature = "silent-payments")]
        {
            Some(self.ecdh_state())
        }
        #[cfg(not(feature = "silent-payments"))]
        {
            Some(self.proprietaries_state())
        }
    }

    fn output_index_pair(&self) -> OutputIndexPair<'e> {
        KeyValueEncoder::from_sized_kv(
            CompactSizeEncoder::new_u64(PSBT_IN_OUTPUT_INDEX),
            self.input.spent_output_index.psbt_encoder(),
        )
    }

    fn sequence_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.sequence {
            Some(seq) => Some(EncoderState::Sequence(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_SEQUENCE),
                seq.psbt_encoder(),
            ))),
            None => self.min_time_state(),
        }
    }

    fn min_time_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.min_time {
            Some(min_time) => Some(EncoderState::MinTime(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_REQUIRED_TIME_LOCKTIME),
                min_time.psbt_encoder(),
            ))),
            None => self.min_height_state(),
        }
    }

    fn min_height_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.min_height {
            Some(min_height) => Some(EncoderState::MinHeight(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_REQUIRED_HEIGHT_LOCKTIME),
                min_height.psbt_encoder(),
            ))),
            None => self.non_witness_utxo_state(),
        }
    }

    fn non_witness_utxo_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.non_witness_utxo {
            Some(tx) => {
                let exact = ExactLenEncoder::new(tx, tx.total_size());
                Some(EncoderState::NonWitnessUtxo(KeyValueEncoder::from_sized_kv(
                    CompactSizeEncoder::new_u64(PSBT_IN_NON_WITNESS_UTXO),
                    exact,
                )))
            }
            None => self.witness_utxo_state(),
        }
    }

    fn witness_utxo_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.witness_utxo {
            Some(tx_out) => Some(EncoderState::WitnessUtxo(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_WITNESS_UTXO),
                tx_out.psbt_encoder(),
            ))),
            None => Some(self.partial_sigs_state()),
        }
    }

    fn partial_sigs_state(&self) -> EncoderState<'e> {
        EncoderState::PartialSigs(IterEncoder::new(PartialSigIter::new(
            self.input.partial_sigs.iter(),
        )))
    }

    fn sighash_type_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.sighash_type {
            Some(sighash) => Some(EncoderState::SighashType(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_SIGHASH_TYPE),
                sighash.psbt_encoder(),
            ))),
            None => self.redeem_script_state(),
        }
    }

    fn redeem_script_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.redeem_script {
            Some(script) => Some(EncoderState::RedeemScript(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_REDEEM_SCRIPT),
                script.psbt_encoder(),
            ))),
            None => self.witness_script_state(),
        }
    }

    fn witness_script_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.witness_script {
            Some(script) => Some(EncoderState::WitnessScript(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_WITNESS_SCRIPT),
                script.psbt_encoder(),
            ))),
            None => Some(self.bip32_derivations_state()),
        }
    }

    fn bip32_derivations_state(&self) -> EncoderState<'e> {
        EncoderState::Bip32Derivations(IterEncoder::new(Bip32DerivationIter::new(
            self.input.bip32_derivations.iter(),
        )))
    }

    fn final_script_sig_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.final_script_sig {
            Some(script) => Some(EncoderState::FinalScriptSig(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_FINAL_SCRIPTSIG),
                script.psbt_encoder(),
            ))),
            None => self.final_script_witness_state(),
        }
    }

    fn final_script_witness_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.final_script_witness {
            Some(witness) => {
                let exact = ExactLenEncoder::new(witness, witness.size());
                Some(EncoderState::FinalScriptWitness(KeyValueEncoder::from_sized_kv(
                    CompactSizeEncoder::new_u64(PSBT_IN_FINAL_SCRIPTWITNESS),
                    exact,
                )))
            }
            None => self.por_commitment_state(),
        }
    }

    fn por_commitment_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.por_commitment {
            Some(msg) => Some(EncoderState::PorCommitment(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_POR_COMMITMENT),
                msg.psbt_encoder(),
            ))),
            None => Some(self.ripemd160_state()),
        }
    }

    fn ripemd160_state(&self) -> EncoderState<'e> {
        EncoderState::Ripemd160Preimages(IterEncoder::new(Ripemd160Iter::new(
            self.input.ripemd160_preimages.iter(),
        )))
    }

    fn sha256_state(&self) -> EncoderState<'e> {
        EncoderState::Sha256Preimages(IterEncoder::new(Sha256Iter::new(
            self.input.sha256_preimages.iter(),
        )))
    }

    fn hash160_state(&self) -> EncoderState<'e> {
        EncoderState::Hash160Preimages(IterEncoder::new(Hash160Iter::new(
            self.input.hash160_preimages.iter(),
        )))
    }

    fn hash256_state(&self) -> EncoderState<'e> {
        EncoderState::Hash256Preimages(IterEncoder::new(Hash256Iter::new(
            self.input.hash256_preimages.iter(),
        )))
    }

    fn tap_key_sig_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.tap_key_sig {
            Some(sig) => Some(EncoderState::TapKeySig(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_TAP_KEY_SIG),
                sig.psbt_encoder(),
            ))),
            None => Some(self.tap_script_sigs_state()),
        }
    }

    fn tap_script_sigs_state(&self) -> EncoderState<'e> {
        EncoderState::TapScriptSigs(IterEncoder::new(TapScriptSigIter::new(
            self.input.tap_script_sigs.iter(),
        )))
    }

    fn tap_scripts_state(&self) -> EncoderState<'e> {
        EncoderState::TapScripts(IterEncoder::new(TapScriptIter::new(
            self.input.tap_scripts.iter(),
        )))
    }

    fn tap_key_origins_state(&self) -> EncoderState<'e> {
        EncoderState::TapKeyOrigins(IterEncoder::new(TapKeyOriginIter::new(
            self.input.tap_key_origins.iter(),
        )))
    }

    fn tap_internal_key_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.tap_internal_key {
            Some(key) => Some(EncoderState::TapInternalKey(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_TAP_INTERNAL_KEY),
                key.psbt_encoder(),
            ))),
            None => self.tap_merkle_root_state(),
        }
    }

    fn tap_merkle_root_state(&self) -> Option<EncoderState<'e>> {
        match &self.input.tap_merkle_root {
            Some(root) => Some(EncoderState::TapMerkleRoot(KeyValueEncoder::from_sized_kv(
                CompactSizeEncoder::new_u64(PSBT_IN_TAP_MERKLE_ROOT),
                root.psbt_encoder(),
            ))),
            None => self.first_collection_after_tap_merkle_root(),
        }
    }

    #[cfg(feature = "silent-payments")]
    fn ecdh_state(&self) -> EncoderState<'e> {
        EncoderState::Ecdh(IterEncoder::new(EcdhPairIter::new(self.input.sp_ecdh_shares.iter())))
    }

    #[cfg(feature = "silent-payments")]
    fn dleq_state(&self) -> EncoderState<'e> {
        EncoderState::Dleq(IterEncoder::new(DleqPairIter::new(self.input.sp_dleq_proofs.iter())))
    }

    fn proprietaries_state(&self) -> EncoderState<'e> {
        EncoderState::Proprietaries(IterEncoder::new(ProprietaryKeyValueIter(
            self.input.proprietaries.iter(),
        )))
    }

    fn unknowns_state(&self) -> EncoderState<'e> {
        EncoderState::Unknowns(IterEncoder::new(UnknownKeyValueIter::new(&self.input.unknowns)))
    }
}

impl Encoder for InputMapEncoder<'_> {
    fn current_chunk(&self) -> &[u8] {
        match &self.state {
            EncoderState::PreviousTxid(e) => e.current_chunk(),
            EncoderState::OutputIndex(e) => e.current_chunk(),
            EncoderState::Sequence(e) => e.current_chunk(),
            EncoderState::MinTime(e) => e.current_chunk(),
            EncoderState::MinHeight(e) => e.current_chunk(),
            EncoderState::NonWitnessUtxo(e) => e.current_chunk(),
            EncoderState::WitnessUtxo(e) => e.current_chunk(),
            EncoderState::PartialSigs(e) => e.current_chunk(),
            EncoderState::SighashType(e) => e.current_chunk(),
            EncoderState::RedeemScript(e) => e.current_chunk(),
            EncoderState::WitnessScript(e) => e.current_chunk(),
            EncoderState::Bip32Derivations(e) => e.current_chunk(),
            EncoderState::FinalScriptSig(e) => e.current_chunk(),
            EncoderState::FinalScriptWitness(e) => e.current_chunk(),
            EncoderState::PorCommitment(e) => e.current_chunk(),
            EncoderState::Ripemd160Preimages(e) => e.current_chunk(),
            EncoderState::Sha256Preimages(e) => e.current_chunk(),
            EncoderState::Hash160Preimages(e) => e.current_chunk(),
            EncoderState::Hash256Preimages(e) => e.current_chunk(),
            EncoderState::TapKeySig(e) => e.current_chunk(),
            EncoderState::TapScriptSigs(e) => e.current_chunk(),
            EncoderState::TapScripts(e) => e.current_chunk(),
            EncoderState::TapKeyOrigins(e) => e.current_chunk(),
            EncoderState::TapInternalKey(e) => e.current_chunk(),
            EncoderState::TapMerkleRoot(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            EncoderState::Ecdh(e) => e.current_chunk(),
            #[cfg(feature = "silent-payments")]
            EncoderState::Dleq(e) => e.current_chunk(),
            EncoderState::Proprietaries(e) => e.current_chunk(),
            EncoderState::Unknowns(e) => e.current_chunk(),
            EncoderState::Separator(e) => e.current_chunk(),
        }
    }

    fn advance(&mut self) -> EncoderStatus {
        let finished = match &mut self.state {
            EncoderState::PreviousTxid(e) => e.advance().has_finished(),
            EncoderState::OutputIndex(e) => e.advance().has_finished(),
            EncoderState::Sequence(e) => e.advance().has_finished(),
            EncoderState::MinTime(e) => e.advance().has_finished(),
            EncoderState::MinHeight(e) => e.advance().has_finished(),
            EncoderState::NonWitnessUtxo(e) => e.advance().has_finished(),
            EncoderState::WitnessUtxo(e) => e.advance().has_finished(),
            EncoderState::PartialSigs(e) => e.advance().has_finished(),
            EncoderState::SighashType(e) => e.advance().has_finished(),
            EncoderState::RedeemScript(e) => e.advance().has_finished(),
            EncoderState::WitnessScript(e) => e.advance().has_finished(),
            EncoderState::Bip32Derivations(e) => e.advance().has_finished(),
            EncoderState::FinalScriptSig(e) => e.advance().has_finished(),
            EncoderState::FinalScriptWitness(e) => e.advance().has_finished(),
            EncoderState::PorCommitment(e) => e.advance().has_finished(),
            EncoderState::Ripemd160Preimages(e) => e.advance().has_finished(),
            EncoderState::Sha256Preimages(e) => e.advance().has_finished(),
            EncoderState::Hash160Preimages(e) => e.advance().has_finished(),
            EncoderState::Hash256Preimages(e) => e.advance().has_finished(),
            EncoderState::TapKeySig(e) => e.advance().has_finished(),
            EncoderState::TapScriptSigs(e) => e.advance().has_finished(),
            EncoderState::TapScripts(e) => e.advance().has_finished(),
            EncoderState::TapKeyOrigins(e) => e.advance().has_finished(),
            EncoderState::TapInternalKey(e) => e.advance().has_finished(),
            EncoderState::TapMerkleRoot(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            EncoderState::Ecdh(e) => e.advance().has_finished(),
            #[cfg(feature = "silent-payments")]
            EncoderState::Dleq(e) => e.advance().has_finished(),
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

impl PsbtEncode for Input {
    type Encoder<'e> = InputMapEncoder<'e>;

    fn psbt_encoder(&self) -> Self::Encoder<'_> {
        // `<input-map> := <keypair>* 0x00`
        InputMapEncoder::new(self)
    }
}

/// Enables building an [`Input`] using the standard builder pattern.
#[derive(Debug)]
pub struct InputBuilder(Input);

impl InputBuilder {
    /// Creates a new builder that can be used to build an [`Input`] that spends `previous_output`.
    pub fn new(previous_output: &OutPoint) -> Self { Self(Input::new(previous_output)) }

    /// Sets the [`Input::min_time()`] field.
    pub fn minimum_required_time_based_lock_time(mut self, lock: absolute::Time) -> Self {
        self.0.min_time = Some(lock);
        self
    }

    /// Sets the [`Input::min_height()`] field.
    pub fn minimum_required_height_based_lock_time(mut self, lock: RequiredHeightLockTime) -> Self {
        self.0.min_height = Some(lock);
        self
    }

    /// Funds this input with a segwit UTXO.
    pub fn segwit_fund(mut self, utxo: TxOut) -> Self {
        self.0.witness_utxo = Some(utxo);
        self
    }

    /// Funds this input with a legacy UTXO.
    ///
    /// # Errors
    ///
    /// * [`FundingUtxoError::MismatchingTxid`] if the transaction's txid does not match
    ///   [`Input::previous_txid`].
    /// * [`FundingUtxoError::OutOfBounds`] if the spent output index is out of range for this
    ///   transaction's output list.
    pub fn legacy_fund(mut self, tx: Transaction) -> Result<Self, FundingUtxoError> {
        if tx.compute_txid() != self.0.previous_txid {
            return Err(FundingUtxoError::MismatchingTxid);
        }
        let vout = usize::from(self.0.spent_output_index);
        if tx.output.get(vout).is_none() {
            return Err(FundingUtxoError::OutOfBounds { vout, len: tx.output.len() });
        }
        self.0.non_witness_utxo = Some(tx);
        Ok(self)
    }

    /// Sets the [`Input::por_commitment`] field (BIP-127).
    pub fn por_commitment(mut self, msg: PorCommitment) -> Self {
        self.0.por_commitment = Some(msg);
        self
    }

    /// Builds the [`Input`].
    pub fn build(self) -> Input { self.0 }
}

/// Scripts for a finalized input.
#[cfg(feature = "miniscript")]
#[derive(Debug, Clone)]
pub(crate) enum FinalScripts {
    /// Native segwit (P2WPKH, P2WSH, P2TR): witness only, no scriptSig.
    Segwit {
        /// The final script witness.
        witness: Witness,
    },
    /// P2SH-wrapped segwit (SH-WPKH, SH-WSH): redeem script push and witness.
    Wrapped {
        /// The final scriptSig (redeem script push).
        script_sig: ScriptBuf,
        /// The final script witness.
        witness: Witness,
    },
    /// Legacy (P2PKH, bare P2SH): scriptSig only, no witness.
    Legacy {
        /// The final scriptSig.
        script_sig: ScriptBuf,
    },
}

/// Error combining two input maps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CombineError {
    /// The previous txids are not the same.
    PreviousTxidMismatch {
        /// Attempted to combine a PSBT with `this` previous txid.
        this: Txid,
        /// Into a PSBT with `that` previous txid.
        that: Txid,
    },
    /// The spent output indecies are not the same.
    SpentOutputIndexMismatch {
        /// Attempted to combine a PSBT with `this` spent output index.
        this: u32,
        /// Into a PSBT with `that` spent output index.
        that: u32,
    },
    /// The witness UTXOs are not the same.
    WitnessUtxoMismatch {
        /// Attempted to combine a PSBT with `this` witness UTXO.
        this: TxOut,
        /// Into a PSBT with `that` witness UTXO.
        that: TxOut,
    },
    /// The non-witness UTXOs are not the same transaction.
    NonWitnessUtxoMismatch {
        /// Attempted to combine a PSBT spending `this` transaction.
        this: Txid,
        /// Into a PSBT spending `that` transaction.
        that: Txid,
    },
    /// The witness UTXO and the non-witness UTXO describe different spent outputs.
    UtxoMismatch {
        /// The output in the `witness_utxo` field.
        witness: TxOut,
        /// The output at the spent output index of the `non_witness_utxo` transaction.
        non_witness: TxOut,
    },
}
impl fmt::Display for CombineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreviousTxidMismatch { ref this, ref that } => {
                write!(f, "combine two PSBTs with different previous txids: {:?} {:?}", this, that)
            }
            Self::SpentOutputIndexMismatch { ref this, ref that } => write!(
                f,
                "combine two PSBTs with different spent output indecies: {:?} {:?}",
                this, that
            ),
            Self::WitnessUtxoMismatch { ref this, ref that } =>
                write!(f, "combine two PSBTs with different witness UTXOs: {:?} {:?}", this, that),
            Self::NonWitnessUtxoMismatch { ref this, ref that } => write!(
                f,
                "combine two PSBTs with different non-witness UTXOs: {:?} {:?}",
                this, that
            ),
            Self::UtxoMismatch { ref witness, ref non_witness } => write!(
                f,
                "combine two PSBTs with conflicting witness and non-witness UTXOs: {:?} {:?}",
                witness, non_witness
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CombineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PreviousTxidMismatch { .. }
            | Self::SpentOutputIndexMismatch { .. }
            | Self::WitnessUtxoMismatch { .. }
            | Self::NonWitnessUtxoMismatch { .. }
            | Self::UtxoMismatch { .. } => None,
        }
    }
}

/// Encoder for the spent-output-index key-value pair (PSBT_IN_OUTPUT_INDEX).
pub(crate) type OutputIndexPair<'e> = KeyValueEncoder<CompactSizeEncoder, VoutEncoder<'e>>;
/// Encoder for the previous-txid key-value pair (PSBT_IN_PREVIOUS_TXID).
pub(crate) type PreviousTxidPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <Txid as PsbtEncode>::Encoder<'e>>;
/// Encoder for the sequence key-value pair (PSBT_IN_SEQUENCE).
pub(crate) type SequencePair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <Sequence as PsbtEncode>::Encoder<'e>>;
/// Encoder for the required-time-locktime key-value pair (PSBT_IN_REQUIRED_TIME_LOCKTIME).
pub(crate) type MinTimePair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <absolute::Time as PsbtEncode>::Encoder<'e>>;
/// Encoder for the required-height-locktime key-value pair (PSBT_IN_REQUIRED_HEIGHT_LOCKTIME).
pub(crate) type MinHeightPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <RequiredHeightLockTime as PsbtEncode>::Encoder<'e>>;
/// Encoder for the sighash-type key-value pair (PSBT_IN_SIGHASH_TYPE).
pub(crate) type SighashPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <PsbtSighashType as PsbtEncode>::Encoder<'e>>;
/// Iterator yielding ripemd-160 pre-image entries (PSBT_IN_RIPEMD160).
pub(crate) type Ripemd160Iter<'e> =
    BytesKeyValueIter<btree_map::Iter<'e, ripemd160::Hash, Vec<u8>>, PSBT_IN_RIPEMD160>;
/// Iterator yielding hash-160 pre-image entries (PSBT_IN_HASH160).
pub(crate) type Hash160Iter<'e> =
    BytesKeyValueIter<btree_map::Iter<'e, hash160::Hash, Vec<u8>>, PSBT_IN_HASH160>;
/// Iterator yielding sha-256 pre-image entries (PSBT_IN_SHA256).
pub(crate) type Sha256Iter<'e> =
    BytesKeyValueIter<btree_map::Iter<'e, sha256::Hash, Vec<u8>>, PSBT_IN_SHA256>;
/// Iterator yielding double-sha-256 pre-image entries (PSBT_IN_HASH256).
pub(crate) type Hash256Iter<'e> =
    BytesKeyValueIter<btree_map::Iter<'e, sha256d::Hash, Vec<u8>>, PSBT_IN_HASH256>;
/// Iterator yielding partial-signature entries (PSBT_IN_PARTIAL_SIG).
pub(crate) type PartialSigIter<'e> =
    KeyValueIter<btree_map::Iter<'e, PublicKey, bitcoin::ecdsa::Signature>, PSBT_IN_PARTIAL_SIG>;
/// Encoder for the taproot key-sig key-value pair (PSBT_IN_TAP_KEY_SIG).
pub(crate) type TapKeySigPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <bitcoin::taproot::Signature as PsbtEncode>::Encoder<'e>>;

bitcoin_consensus_encoding::encoder_newtype_exact! {
    /// Encoder for a `(XOnlyPublicKey, TapLeafHash)` composite (32 byte + 32 byte).
    pub struct XOnlyLeafHashPairEncoder<'e>(Encoder2<ArrayEncoder<32>, ArrayEncoder<32>>);
}

impl PsbtEncode for (XOnlyPublicKey, TapLeafHash) {
    type Encoder<'e>
        = XOnlyLeafHashPairEncoder<'e>
    where
        Self: 'e;

    fn psbt_encoder(&self) -> Self::Encoder<'_> {
        XOnlyLeafHashPairEncoder::new(Encoder2::new(self.0.psbt_encoder(), self.1.psbt_encoder()))
    }
}

/// Iterator yielding tap-script-sig entries (PSBT_IN_TAP_SCRIPT_SIG).
pub(crate) type TapScriptSigIter<'e> = KeyValueIter<
    btree_map::Iter<'e, (XOnlyPublicKey, TapLeafHash), bitcoin::taproot::Signature>,
    PSBT_IN_TAP_SCRIPT_SIG,
>;
/// Iterator yielding tap-leaf-script entries (PSBT_IN_TAP_LEAF_SCRIPT).
pub(crate) type TapScriptIter<'e> =
    KeyValueIter<btree_map::Iter<'e, ControlBlock, TapLeafScript>, PSBT_IN_TAP_LEAF_SCRIPT>;
/// Iterator yielding bip-32 derivation entries (PSBT_IN_BIP32_DERIVATION).
pub(crate) type Bip32DerivationIter<'e> =
    KeyValueIter<btree_map::Iter<'e, PublicKey, KeySource>, PSBT_IN_BIP32_DERIVATION>;
/// Iterator yielding tap-key-origin entries (PSBT_IN_TAP_BIP32_DERIVATION).
pub(crate) type TapKeyOriginIter<'e> = KeyValueIter<
    btree_map::Iter<'e, XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
    PSBT_IN_TAP_BIP32_DERIVATION,
>;
/// Encoder for the non-witness-utxo key-value pair (PSBT_IN_NON_WITNESS_UTXO).
pub(crate) type NonWitnessUtxoPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, ExactLenEncoder<'e, Transaction>>;
/// Encoder for the witness-utxo key-value pair (PSBT_IN_WITNESS_UTXO).
pub(crate) type WitnessUtxoPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <TxOut as PsbtEncode>::Encoder<'e>>;
/// Encoder for the final-script-witness key-value pair (PSBT_IN_FINAL_SCRIPT_WITNESS).
pub(crate) type FinalScriptWitnessPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, ExactLenEncoder<'e, Witness>>;
/// Encoder for the proof-of-reserves commitment key-value pair (PSBT_IN_POR_COMMITMENT).
pub(crate) type PorCommitmentPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <PorCommitment as PsbtEncode>::Encoder<'e>>;
#[cfg(feature = "silent-payments")]
/// Iterator yielding ECDH-share entries for silent payments (PSBT_IN_SP_ECDH_SHARE).
pub(crate) type EcdhPairIter<'e> = KeyValueIter<
    btree_map::Iter<'e, CompressedPublicKey, CompressedPublicKey>,
    PSBT_IN_SP_ECDH_SHARE,
>;
#[cfg(feature = "silent-payments")]
/// Iterator yielding DLEQ-proof entries for silent payments (PSBT_IN_SP_DLEQ).
pub(crate) type DleqPairIter<'e> =
    KeyValueIter<btree_map::Iter<'e, CompressedPublicKey, DleqProof>, PSBT_IN_SP_DLEQ>;
/// Encoder for the tap-merkle-root key-value pair (PSBT_IN_TAP_MERKLE_ROOT).
pub(crate) type TapMerkleRootPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <TapNodeHash as PsbtEncode>::Encoder<'e>>;

#[cfg(test)]
#[cfg(feature = "std")]
mod test {
    use alloc::string::String;
    use alloc::vec;

    use bitcoin::Amount;

    use super::*;
    use crate::encoding::encode_to_vec;
    use crate::map::ProprietaryType;

    fn out_point() -> OutPoint {
        let txid = Txid::hash(b"some arbitrary bytes");
        let vout = 0xab;
        OutPoint { txid, vout }
    }

    #[test]
    fn serialize_roundtrip() {
        let input = Input::new(&out_point());

        let encoded = encode_to_vec(&input);

        let decoded =
            crate::encoding::decode_from_slice::<Input>(&encoded).expect("failed to decode");

        assert_eq!(decoded, input);
    }

    #[test]
    fn encode_nonempty() {
        let input = Input::new(&out_point());
        let bytes = crate::encoding::encode_to_vec(&input);
        assert!(!bytes.is_empty());
        assert!(bytes.len() > 1, "map must have at least one keypair before separator");
        assert_eq!(
            bytes.last(),
            Some(&crate::consts::PSBT_SEPARATOR),
            "input map must end with separator"
        );
    }

    #[test]
    fn read_limit_lifecycle() {
        let input = Input::new(&out_point());
        let bytes = crate::encoding::encode_to_vec(&input);

        let mut decoder = InputDecoder::default();
        assert_eq!(decoder.read_limit(), 1, "fresh decoder should request bytes");

        let mut remaining = &bytes[..];
        assert!(decoder.push_bytes(&mut remaining).unwrap().is_ready());
        assert_eq!(decoder.read_limit(), 0, "completed decoder should request no bytes");
    }

    #[test]
    fn decode_non_witness_utxo_matching_txid() {
        // A non-witness UTXO whose txid matches the input's previous txid is valid.
        let funding_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let txid = funding_tx.compute_txid();

        let mut input = Input::new(&OutPoint { txid, vout: 0 });
        input.non_witness_utxo = Some(funding_tx);

        let bytes = crate::encoding::encode_to_vec(&input);
        let mut decoder = InputDecoder::default();
        let mut remaining = &bytes[..];
        assert!(decoder.push_bytes(&mut remaining).unwrap().is_ready());
        let decoded = decoder.end().expect("matching txid must decode");
        assert_eq!(decoded.previous_txid, txid);
    }

    #[test]
    fn combine_keeps_non_witness_utxo_when_witness_utxo_added() {
        // BIP 174 permits both UTXO fields on one input and requires a combiner
        // to retain all key-value pairs.
        // Matches Bitcoin Core's PSBTInput::Merge, which never clears
        // non_witness_utxo when filling witness_utxo.
        let funding_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let txid = funding_tx.compute_txid();
        let out_point = OutPoint { txid, vout: 0 };

        let mut a = Input::new(&out_point);
        a.non_witness_utxo = Some(funding_tx);

        let mut b = Input::new(&out_point);
        b.witness_utxo = Some(TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        });

        a.combine(b).expect("combine of same outpoint must succeed");

        assert!(a.witness_utxo.is_some(), "witness_utxo must be filled from other");
        assert!(
            a.non_witness_utxo.is_some(),
            "combiner must retain non_witness_utxo (BIP 174); without it amounts cannot be verified for non-p2tr scripts"
        );
    }

    #[test]
    fn combine_fills_from_other_when_self_finalized() {
        let mut a = Input::new(&out_point());
        a.final_script_witness = Some(Witness::from_slice(&[vec![0x01]]));

        let mut b = Input::new(&out_point());
        b.final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
        b.final_script_witness = Some(Witness::from_slice(&[vec![0x02]]));
        b.sequence = Some(Sequence::from_consensus(10));
        b.unknowns.insert(
            InputUnknownKey::new(Key { type_value: 0x7F, key: vec![0xaa] }).unwrap(),
            vec![0xbb],
        );

        a.combine(b).expect("combining into a finalized input fills missing fields");

        assert_eq!(a.final_script_witness.as_ref().unwrap().nth(0), Some(&[0x01][..]));
        assert_eq!(
            a.final_script_sig,
            Some(ScriptBuf::from_bytes(vec![0x51])),
            "final_script_sig must be filled from other"
        );
        assert_eq!(a.sequence, Some(Sequence::from_consensus(10)));
        assert!(a.unknowns.contains_key(
            &InputUnknownKey::new(Key { type_value: 0x7F, key: vec![0xaa] }).unwrap(),
        ));
    }

    #[test]
    fn combine_fills_from_other_when_other_finalized() {
        let mut a = Input::new(&out_point());
        a.sequence = Some(Sequence::from_consensus(10));

        let mut b = Input::new(&out_point());
        b.final_script_witness = Some(Witness::from_slice(&[vec![0x01]]));
        b.unknowns.insert(
            InputUnknownKey::new(Key { type_value: 0x7F, key: vec![0xaa] }).unwrap(),
            vec![0xbb],
        );

        a.combine(b).expect("finalized other merges into unfinalized self via fill-in");

        assert_eq!(a.final_script_witness.as_ref().unwrap().nth(0), Some(&[0x01][..]));
        assert_eq!(a.sequence, Some(Sequence::from_consensus(10)));
        assert!(a.unknowns.contains_key(
            &InputUnknownKey::new(Key { type_value: 0x7F, key: vec![0xaa] }).unwrap()
        ));
    }

    #[test]
    fn combine_keeps_self_when_both_finalized() {
        let mut a = Input::new(&out_point());
        a.final_script_witness = Some(Witness::from_slice(&[vec![0x01]]));

        let mut b = Input::new(&out_point());
        b.final_script_witness = Some(Witness::from_slice(&[vec![0x02]]));

        a.combine(b).expect("both finalized: self value is kept");
        assert_eq!(a.final_script_witness.as_ref().unwrap().nth(0), Some(&[0x01][..]));
    }

    #[test]
    fn decode_non_witness_utxo_mismatched_txid() {
        // A non-witness UTXO whose txid does not match the previous txid is invalid.
        let funding_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::locktime::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let mut input = Input::new(&out_point());
        input.non_witness_utxo = Some(funding_tx);

        let bytes = crate::encoding::encode_to_vec(&input);
        let mut decoder = InputDecoder::default();
        let mut remaining = &bytes[..];
        assert!(decoder.push_bytes(&mut remaining).unwrap().is_ready());
        match decoder.end() {
            Err(InputDecodeError::IncorrectNonWitnessUtxo { .. }) => {}
            other => panic!("expected IncorrectNonWitnessUtxo, got {other:?}"),
        }
    }

    // Asserts encode-decode roundtrip for input
    fn check_input(input: &Input) {
        let encoded = crate::encoding::encode_to_vec(input);
        assert_eq!(
            encoded.last(),
            Some(&crate::consts::PSBT_SEPARATOR),
            "input map must end with separator"
        );

        let decoded =
            crate::encoding::decode_from_slice::<Input>(&encoded).expect("failed to decode");
        assert_eq!(decoded, input.clone());
    }

    #[test]
    fn encode_default() {
        let input = Input::new(&out_point());
        check_input(&input);
    }

    #[test]
    fn encode_with_sequence_and_lock_times() {
        let mut input = Input::new(&out_point());
        input.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);
        input.min_time =
            Some(bitcoin::locktime::absolute::Time::from_consensus(1_700_000_000).unwrap());
        input.min_height = Some(RequiredHeightLockTime::from_consensus(800_000).unwrap());
        check_input(&input);
    }

    #[test]
    fn encode_with_scripts_and_sighash() {
        let mut input = Input::new(&out_point());
        input.redeem_script = Some(ScriptBuf::from_bytes(Vec::from([0x51u8])));
        input.witness_script = Some(ScriptBuf::from_bytes(Vec::from([0x51u8, 0x52])));
        input.final_script_sig = Some(ScriptBuf::from_bytes(Vec::from([0x51u8])));
        input.sighash_type = Some(PsbtSighashType::ALL);
        check_input(&input);
    }

    #[test]
    fn encode_with_sighash_types() {
        for sigh in [
            PsbtSighashType::ALL,
            EcdsaSighashType::All.into(),
            EcdsaSighashType::AllPlusAnyoneCanPay.into(),
        ] {
            let mut input = Input::new(&out_point());
            input.sighash_type = Some(sigh);
            check_input(&input);
        }
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn finalize_preserves_transaction_fields() {
        // Fields that the Extractor rebuilds the transaction from must survive finalization.
        let mut input = Input::new(&out_point());
        input.witness_utxo = Some(TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        });
        input.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);
        input.min_time =
            Some(bitcoin::locktime::absolute::Time::from_consensus(1_700_000_000).unwrap());
        input.min_height = Some(RequiredHeightLockTime::from_consensus(800_000).unwrap());

        let finalized =
            input.finalize(FinalScripts::Segwit { witness: Witness::from_slice(&[vec![1u8]]) });

        assert_eq!(finalized.sequence, input.sequence);
        assert_eq!(finalized.min_time, input.min_time);
        assert_eq!(finalized.min_height, input.min_height);
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn finalize_retains_unknown_and_proprietary_fields() {
        let mut input = Input::new(&out_point());
        input.witness_utxo = Some(TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        });
        input.proprietaries.insert(
            ProprietaryKey { prefix: b"test".to_vec(), subtype: 0, key: vec![0x01] },
            vec![0x02],
        );
        input.unknowns.insert(
            InputUnknownKey::new(Key { type_value: 0x7f, key: vec![0x03] }).unwrap(),
            vec![0x04],
        );

        let finalized =
            input.finalize(FinalScripts::Segwit { witness: Witness::from_slice(&[vec![1u8]]) });

        assert_eq!(finalized.proprietaries, input.proprietaries);
        assert_eq!(finalized.unknowns, input.unknowns);
    }

    #[test]
    fn is_finalized_requires_a_non_empty_final_record() {
        let mut input = Input::new(&out_point());
        assert!(!input.is_finalized());

        // An explicitly empty witness record, which BIP-174 forbids, does not count.
        input.final_script_witness = Some(Witness::new());
        assert!(!input.is_finalized());

        input.final_script_witness = Some(Witness::from_slice(&[vec![0x01]]));
        assert!(input.is_finalized());

        let mut legacy = Input::new(&out_point());
        legacy.final_script_sig = Some(ScriptBuf::new());
        assert!(!legacy.is_finalized(), "an empty script sig record must not count as finalized");

        legacy.final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
        assert!(legacy.is_finalized());
    }

    #[cfg(feature = "miniscript")]
    #[cfg(feature = "silent-payments")]
    #[test]
    fn finalize_retains_silent_payment_fields() {
        use core::str::FromStr;

        let scan_key = CompressedPublicKey::from_str(
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        )
        .unwrap();

        let mut input = Input::new(&out_point());
        input.witness_utxo = Some(TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        });
        input.sp_ecdh_shares.insert(scan_key, scan_key);
        input.sp_dleq_proofs.insert(scan_key, DleqProof([0x42; 64]));

        let finalized =
            input.finalize(FinalScripts::Segwit { witness: Witness::from_slice(&[vec![1u8]]) });

        assert_eq!(finalized.sp_ecdh_shares, input.sp_ecdh_shares);
        assert_eq!(finalized.sp_dleq_proofs, input.sp_dleq_proofs);
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn finalize_clears_signing_material() {
        // Signing material is cleared once the final scripts exist.
        let mut input = Input::new(&out_point());
        input.witness_utxo = Some(TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        });
        input.sighash_type = Some(PsbtSighashType::ALL);

        let finalized =
            input.finalize(FinalScripts::Segwit { witness: Witness::from_slice(&[vec![1u8]]) });

        assert!(finalized.partial_sigs.is_empty());
        assert!(finalized.sighash_type.is_none());
        assert!(finalized.bip32_derivations.is_empty());
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn clear_signing_material_keeps_final_scripts() {
        // An already-finalized input is canonicalized without disturbing its final scripts.
        let mut input = Input::new(&out_point());
        input.witness_utxo = Some(TxOut {
            value: bitcoin::Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        });
        input.final_script_witness = Some(Witness::from_slice(&[vec![0x01]]));
        input.sighash_type = Some(PsbtSighashType::ALL);

        let cleared = input.clear_signing_material();

        assert_eq!(cleared.final_script_witness, input.final_script_witness);
        assert!(cleared.sighash_type.is_none());
        assert!(cleared.partial_sigs.is_empty());
        assert!(cleared.bip32_derivations.is_empty());
    }

    #[cfg(feature = "miniscript")]
    fn dummy_sig() -> ecdsa::Signature {
        ecdsa::Signature {
            signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[1u8; 64]).unwrap(),
            sighash_type: EcdsaSighashType::All,
        }
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn get_descriptor_p2pk() {
        let pk = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let mut input = Input::new(&out_point());
        input.witness_utxo =
            Some(TxOut { value: Amount::from_sat(1_000), script_pubkey: ScriptBuf::new_p2pk(&pk) });

        let desc = input.get_descriptor().expect("p2pk input must yield a pk descriptor");
        assert_eq!(desc, Descriptor::new_pk(pk));
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn get_descriptor_p2pkh_matches_sig_key() {
        let pk = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let mut input = Input::new(&out_point());
        input.witness_utxo = Some(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new_p2pkh(&pk.pubkey_hash()),
        });
        input.partial_sigs.insert(pk, dummy_sig());

        let desc =
            input.get_descriptor().expect("matching partial sig must yield a pkh descriptor");
        assert_eq!(desc, Descriptor::new_pkh(pk).unwrap());
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn get_descriptor_sh_wpkh_matches_sig_key() {
        let pk = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let redeem_script = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap());
        let mut input = Input::new(&out_point());
        input.witness_utxo =
            Some(TxOut { value: Amount::from_sat(1_000), script_pubkey: redeem_script.to_p2sh() });
        input.redeem_script = Some(redeem_script);
        input.partial_sigs.insert(pk, dummy_sig());

        let desc =
            input.get_descriptor().expect("matching partial sig must yield an sh-wpkh descriptor");
        assert_eq!(desc, Descriptor::new_sh_wpkh(pk).unwrap());
    }

    #[test]
    fn tx_in_defaults_a_missing_sequence_to_final() {
        // An omitted PSBT_IN_SEQUENCE means the final sequence number for the unsigned and
        // signed transaction inputs.
        let mut input = Input::new(&out_point());
        input.final_script_witness = Some(Witness::from_slice(&[vec![1u8]]));

        assert!(input.sequence.is_none());
        assert_eq!(input.unsigned_tx_in().sequence, Sequence::MAX);
        assert_eq!(input.signed_tx_in().sequence, Sequence::MAX);
    }

    #[test]
    fn tx_in_preserves_an_explicit_sequence() {
        let mut input = Input::new(&out_point());
        input.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);
        input.final_script_witness = Some(Witness::from_slice(&[vec![1u8]]));

        assert_eq!(input.unsigned_tx_in().sequence, Sequence::ENABLE_LOCKTIME_NO_RBF);
        assert_eq!(input.signed_tx_in().sequence, Sequence::ENABLE_LOCKTIME_NO_RBF);
    }

    #[test]
    fn has_signature_data_detects_each_signature_source() {
        use bitcoin::secp256k1;

        let input = Input::new(&out_point());
        assert!(!input.has_signature_data());

        let secp = secp256k1::Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[4u8; 32]).unwrap();
        let secp_pk = sk.public_key(&secp);
        let pk = PublicKey::new(secp_pk);
        let (xonly, _parity) = secp_pk.x_only_public_key();

        // ECDSA partial signature.
        let mut input = Input::new(&out_point());
        input.partial_sigs.insert(
            pk,
            ecdsa::Signature {
                signature: secp256k1::ecdsa::Signature::from_compact(&[5u8; 64]).unwrap(),
                sighash_type: EcdsaSighashType::All,
            },
        );
        assert!(input.has_signature_data());

        // Taproot key path signature.
        let mut input = Input::new(&out_point());
        input.tap_key_sig = Some(taproot::Signature {
            signature: secp256k1::schnorr::Signature::from_slice(&[1u8; 64]).unwrap(),
            sighash_type: TapSighashType::Default,
        });
        assert!(input.has_signature_data());

        // Taproot script path signature.
        let mut input = Input::new(&out_point());
        input.tap_script_sigs.insert(
            (xonly, TapLeafHash::from_slice(&[12u8; 32]).unwrap()),
            taproot::Signature {
                signature: secp256k1::schnorr::Signature::from_slice(&[13u8; 64]).unwrap(),
                sighash_type: TapSighashType::Default,
            },
        );
        assert!(input.has_signature_data());

        // Final scriptSig.
        let mut input = Input::new(&out_point());
        input.final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
        assert!(input.has_signature_data());

        // Final scriptWitness.
        let mut input = Input::new(&out_point());
        input.final_script_witness = Some(Witness::from_slice(&[vec![1u8]]));
        assert!(input.has_signature_data());
    }

    #[test]
    fn roundtrip_encoding() {
        use bitcoin::bip32::{DerivationPath, Fingerprint};
        use bitcoin::secp256k1;

        let mut input = Input::new(&out_point());

        // Generate valid keys from secp256k1
        let secp = secp256k1::Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[4u8; 32]).unwrap();
        let secp_pk = sk.public_key(&secp);
        let pk = PublicKey::new(secp_pk);
        let (xonly, _parity) = secp_pk.x_only_public_key();

        input.witness_utxo =
            Some(TxOut { value: Amount::from_sat(1000), script_pubkey: ScriptBuf::new() });
        input.final_script_witness = Some(Witness::from_slice(&[&[0x02u8, 0x03u8]]));
        input.redeem_script = Some(ScriptBuf::from_bytes(vec![0x51]));
        input.witness_script = Some(ScriptBuf::from_bytes(vec![0x52]));
        input.sighash_type = Some(PsbtSighashType::ALL);
        input.por_commitment = Some(PorCommitment(String::from("reserve proof message")));

        input.tap_key_sig = Some(taproot::Signature {
            signature: secp256k1::schnorr::Signature::from_slice(&[1u8; 64]).unwrap(),
            sighash_type: TapSighashType::Default,
        });
        input.tap_internal_key = Some(xonly);
        input.tap_merkle_root = Some(TapNodeHash::from_byte_array([3u8; 32]));

        input.partial_sigs.insert(
            pk,
            ecdsa::Signature {
                signature: secp256k1::ecdsa::Signature::from_compact(&[5u8; 64]).unwrap(),
                sighash_type: EcdsaSighashType::All,
            },
        );

        let ks: KeySource = (Fingerprint::from([6u8; 4]), DerivationPath::default());
        input.bip32_derivations.insert(pk, ks.clone());

        input
            .ripemd160_preimages
            .insert(ripemd160::Hash::from_byte_array([7u8; 20]), vec![0x42; 32]);
        input.sha256_preimages.insert(sha256::Hash::from_byte_array([8u8; 32]), vec![0x43; 32]);
        input.hash160_preimages.insert(hash160::Hash::from_byte_array([9u8; 20]), vec![0x44; 20]);
        input.hash256_preimages.insert(sha256d::Hash::from_byte_array([10u8; 32]), vec![0x45; 32]);

        let leaf = TapLeafHash::from_slice(&[12u8; 32]).unwrap();
        input.tap_script_sigs.insert(
            (xonly, leaf),
            taproot::Signature {
                signature: secp256k1::schnorr::Signature::from_slice(&[13u8; 64]).unwrap(),
                sighash_type: TapSighashType::Default,
            },
        );

        let mut cb_bytes = vec![0x01u8];
        cb_bytes.extend_from_slice(&crate::encoding::encode_to_vec(&xonly));
        input.tap_scripts.insert(
            ControlBlock::decode(&cb_bytes).unwrap(),
            (ScriptBuf::from_bytes(vec![0x53]), bitcoin::taproot::LeafVersion::TapScript),
        );

        input.tap_key_origins.insert(xonly, (vec![leaf], ks));

        input.proprietaries.insert(
            ProprietaryKey::<ProprietaryType> {
                prefix: vec![0xde, 0xad],
                subtype: 42,
                key: vec![0xbe, 0xef],
            },
            vec![0x01, 0x02],
        );

        let encoded = crate::encoding::encode_to_vec(&input);
        let decoded =
            crate::encoding::decode_from_slice::<Input>(&encoded).expect("roundtrip decode failed");
        assert_eq!(decoded, input);
    }

    fn p2tr_tx_out(value: Amount) -> TxOut {
        let xonly = XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap();
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        let script_pubkey = ScriptBuf::new_p2tr(&secp, xonly, None);
        TxOut { value, script_pubkey }
    }

    #[test]
    fn funding_utxo_untrusted_accepts_witness_only_p2tr() {
        // For P2TR the sighash commits to the witness UTXO's value and script, so a
        // witness-only funding UTXO is acceptable even without the full transaction.
        let mut input = Input::new(&out_point());
        input.witness_utxo = Some(p2tr_tx_out(Amount::from_sat(1_000)));

        let utxo = input.funding_utxo_untrusted().expect("witness-only P2TR is acceptable");
        assert_eq!(utxo.value, Amount::from_sat(1_000));
    }

    #[test]
    fn funding_utxo_rejects_mismatching_utxo_forms() {
        // Both forms present but describing different outputs: the witness UTXO must
        // match the output of the funding transaction.
        let pubkey = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let script_pubkey = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().unwrap());
        let funding_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut { value: Amount::from_sat(1_000), script_pubkey }],
        };
        let mut input = Input::new(&OutPoint { txid: funding_tx.compute_txid(), vout: 0 });
        // The witness UTXO claims a different value than the funding transaction pays.
        input.witness_utxo = Some(TxOut {
            value: Amount::from_sat(9_000),
            script_pubkey: funding_tx.output[0].script_pubkey.clone(),
        });
        input.non_witness_utxo = Some(funding_tx);

        assert_eq!(input.funding_utxo().unwrap_err(), FundingUtxoError::MismatchingUtxos);
    }

    #[test]
    fn funding_utxo_rejects_mismatching_utxo_forms_for_p2tr() {
        // P2TR gets the same consistency check: the sighash commits to the witness
        // UTXO, so the two forms must agree when both are provided.
        let funding_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![p2tr_tx_out(Amount::from_sat(1_000))],
        };
        let mut input = Input::new(&OutPoint { txid: funding_tx.compute_txid(), vout: 0 });
        // The witness UTXO claims a different value than the funding transaction pays.
        input.witness_utxo = Some(p2tr_tx_out(Amount::from_sat(9_000)));
        input.non_witness_utxo = Some(funding_tx);

        assert_eq!(input.funding_utxo().unwrap_err(), FundingUtxoError::MismatchingUtxos);
    }
    #[test]
    fn legacy_fund_accepts_matching_tx() {
        let funding_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut { value: Amount::from_sat(1_000), script_pubkey: ScriptBuf::new() }],
        };
        let txid = funding_tx.compute_txid();
        let out_point = OutPoint { txid, vout: 0 };

        let input = InputBuilder::new(&out_point)
            .legacy_fund(funding_tx)
            .expect("matching txid must succeed")
            .build();

        assert_eq!(input.previous_txid, txid);
        assert!(input.non_witness_utxo.is_some());
    }

    #[test]
    fn legacy_fund_rejects_mismatched_txid() {
        let funding_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut { value: Amount::from_sat(1_000), script_pubkey: ScriptBuf::new() }],
        };
        // Use an unrelated txid so the check trips.
        let wrong_out_point = OutPoint { txid: Txid::hash(b"completely different"), vout: 0 };

        let err = InputBuilder::new(&wrong_out_point).legacy_fund(funding_tx).unwrap_err();

        assert_eq!(err, FundingUtxoError::MismatchingTxid);
    }

    #[test]
    fn legacy_fund_rejects_out_of_bounds_vout() {
        let funding_tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut { value: Amount::from_sat(1_000), script_pubkey: ScriptBuf::new() }],
        };
        let txid = funding_tx.compute_txid();
        // vout 5 is past the single output.
        let out_point = OutPoint { txid, vout: 5 };

        let err = InputBuilder::new(&out_point).legacy_fund(funding_tx).unwrap_err();

        assert_eq!(err, FundingUtxoError::OutOfBounds { vout: 5, len: 1 });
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
            (PSBT_IN_PREVIOUS_TXID, true),
            (PSBT_IN_OUTPUT_INDEX, true),
            (PSBT_IN_SEQUENCE, true),
            (PSBT_IN_REQUIRED_TIME_LOCKTIME, true),
            (PSBT_IN_REQUIRED_HEIGHT_LOCKTIME, true),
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
                        DecoderStage::from_key(key).unwrap_err(),
                        InputDecodeError::KeyDecode(KeyDecodeError::InvalidKeyData(_))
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

    #[cfg(feature = "miniscript")]
    mod plan {
        use alloc::format;
        use alloc::string::ToString;
        use core::str::FromStr;

        use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        use bitcoin::secp256k1::Secp256k1;
        use bitcoin::{relative, Network};
        use miniscript::descriptor::{DefiniteDescriptorKey, DescriptorPublicKey, TapTree, Tr};
        use miniscript::plan::{
            AssetProvider, Assets, CanSign, TaprootAvailableLeaves, TaprootCanSign,
        };
        use miniscript::{ExtParams, Miniscript, Tap};

        use super::*;

        #[test]
        fn input_wpkh_writes_bip32_derivation() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor =
                Descriptor::<DefiniteDescriptorKey>::from_str(&format!("wpkh({}/0/0)", xpub))
                    .unwrap();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();
            let descriptor_key = descriptor.iter_pk().next().unwrap();

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            let (pk, source) = input.bip32_derivations.iter().next().unwrap();
            assert_eq!(pk, &descriptor_key.to_public_key());
            assert_eq!(source.0, xpriv.fingerprint(&secp));
            assert_eq!(source.1, DerivationPath::from_str("m/0/0").unwrap());
            assert!(input.witness_script.is_none());
            assert!(input.redeem_script.is_none());
            assert!(input.sequence.is_none());
        }

        #[test]
        fn input_wpkh_raw_key_records_master_path() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let raw_pk = PublicKey::new(
                xpriv
                    .derive_priv(&secp, &DerivationPath::from_str("m/0").unwrap())
                    .unwrap()
                    .to_keypair(&secp)
                    .public_key(),
            );
            // A raw key: hex only, no origin info.
            let descriptor =
                Descriptor::<DefiniteDescriptorKey>::from_str(&format!("wpkh({})", raw_pk))
                    .unwrap();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();
            let descriptor_key = descriptor.iter_pk().next().unwrap();

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            // Raw keys have no derivation path: the master path is recorded so the
            // signer can fall back to a pubkey lookup.
            let expected =
                KeySource::from((descriptor_key.master_fingerprint(), DerivationPath::master()));
            assert_eq!(input.bip32_derivations.get(&raw_pk), Some(&expected));
        }

        #[test]
        fn input_tr_key_spend() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor =
                Descriptor::<DefiniteDescriptorKey>::from_str(&format!("tr({}/0/0)", xpub))
                    .unwrap();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();
            let xonly = descriptor.iter_pk().next().unwrap().to_x_only_pubkey();
            let key_source = KeySource::from((
                xpriv.fingerprint(&secp),
                DerivationPath::from_str("m/0/0").unwrap(),
            ));

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            assert_eq!(input.tap_internal_key, Some(xonly));
            assert_eq!(input.tap_merkle_root, None);
            assert!(input.tap_scripts.is_empty());
            // A key-spend plan records no leaf hashes.
            assert_eq!(input.tap_key_origins.get(&xonly), Some(&(Vec::new(), key_source)));
        }

        #[test]
        fn input_tr_raw_key_records_master_path() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            // A raw key: hex only, no origin info.
            let xonly = XOnlyPublicKey::from(xpub.public_key);
            let descriptor =
                Descriptor::<DefiniteDescriptorKey>::from_str(&format!("tr({})", xonly)).unwrap();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();
            let descriptor_key = descriptor.iter_pk().next().unwrap();

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            // Raw keys have no derivation path: the master path is recorded (with no
            // leaf hashes, key spend) so the signer can fall back to a pubkey lookup.
            let expected =
                KeySource::from((descriptor_key.master_fingerprint(), DerivationPath::master()));
            assert_eq!(input.tap_key_origins.get(&xonly), Some(&(Vec::new(), expected)));
            assert_eq!(input.tap_internal_key, Some(xonly));
        }

        #[test]
        fn input_tr_script_spend_includes_leaf_hash() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                "tr({}/0/1,pkh({}/0/2))",
                xpub, xpub
            ))
            .unwrap();

            // Script-spend-only assets force the plan onto the `pkh` leaf.
            let script_spend_only = CanSign {
                ecdsa: false,
                taproot: TaprootCanSign {
                    key_spend: false,
                    script_spend: TaprootAvailableLeaves::Any,
                    sighash_default: true,
                },
            };
            let mut assets = Assets::new();
            for path in ["m/0/1", "m/0/2"] {
                let source = KeySource::from((
                    xpriv.fingerprint(&secp),
                    DerivationPath::from_str(path).unwrap(),
                ));
                assets.keys.insert((source, script_spend_only.clone()));
            }

            let plan = descriptor.plan(&assets).unwrap();
            // The planned leaf hash, as recorded by the plan's witness template.
            let leaf_hash = plan
                .witness_template()
                .iter()
                .find_map(|item| match item {
                    Placeholder::SchnorrSigPk(_, SchnorrSigType::ScriptSpend { leaf_hash }, _) =>
                        Some(*leaf_hash),
                    _ => None,
                })
                .expect("script-spend plan must have a schnorr sig placeholder");

            let input = Input::from_plan(&out_point(), &plan);

            assert!(input.tap_internal_key.is_none());
            assert!(input.tap_merkle_root.is_some());
            // The planned leaf hash is included so the signer discovers which leaf to sign for.
            let (leaf_hashes, source) = input.tap_key_origins.values().next().unwrap();
            assert_eq!(leaf_hashes, &Vec::from([leaf_hash]));
            assert_eq!(source.1, DerivationPath::from_str("m/0/2").unwrap());
            assert_eq!(input.tap_scripts.len(), 1);
        }

        #[test]
        fn input_multi_a_records_all_key_origins() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                "tr({}/0/0,multi_a(2,{}/0/1,{}/0/2))",
                xpub, xpub, xpub
            ))
            .unwrap();

            // Script-spend-only assets force the plan onto the `multi_a` leaf.
            let script_spend_only = CanSign {
                ecdsa: false,
                taproot: TaprootCanSign {
                    key_spend: false,
                    script_spend: TaprootAvailableLeaves::Any,
                    sighash_default: true,
                },
            };
            let mut assets = Assets::new();
            for path in ["m/0/1", "m/0/2"] {
                let source = KeySource::from((
                    xpriv.fingerprint(&secp),
                    DerivationPath::from_str(path).unwrap(),
                ));
                assets.keys.insert((source, script_spend_only.clone()));
            }

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            // The signer only signs keys listed in `tap_key_origins`, so every key
            // of the planned `multi_a` leaf needs an entry.
            assert_eq!(input.tap_key_origins.len(), 2);
            for path in ["m/0/1", "m/0/2"] {
                let source = KeySource::from((
                    xpriv.fingerprint(&secp),
                    DerivationPath::from_str(path).unwrap(),
                ));
                assert!(input.tap_key_origins.values().any(|(_, s)| s == &source));
            }
        }

        #[test]
        fn input_writes_absolute_timelock() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                "wsh(and_v(v:pk({}/0/0),after(100)))",
                xpub
            ))
            .unwrap();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();
            let assets = assets.after(absolute::LockTime::from_height(100).unwrap());

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            assert_eq!(
                input.min_height,
                Some(RequiredHeightLockTime::from_consensus(100).unwrap())
            );
            assert_eq!(input.min_time, None);
            // The finalizer's `check_after` requires a non-final sequence.
            assert_eq!(input.sequence, Some(Sequence::ENABLE_LOCKTIME_NO_RBF));
            assert!(input.witness_script.is_some());
        }

        #[test]
        fn input_writes_relative_timelock() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                "wsh(and_v(v:pk({}/0/0),older(10)))",
                xpub
            ))
            .unwrap();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();
            let assets = assets.older(relative::LockTime::from_consensus(10).unwrap());

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            assert_eq!(input.sequence, Some(Sequence::from_consensus(10)));
            assert_eq!(input.min_height, None);
            assert_eq!(input.min_time, None);
            assert!(input.witness_script.is_some());
        }

        mod raw_pkh {
            // raw_pkh seems to be outside of the "sane" miniscript fragments:
            // https://git.rust-bitcoin.org/rust-bitcoin/rust-miniscript/issues/1056, but they are a
            // valid expression anyway. Scoping the test module for easy discoverability of the
            // related tests.
            use super::*;

            /// An asset provider that resolves raw `pk_h` fragments by hash lookup only; every other
            /// lookup is unavailable, forcing plans onto the raw-pkh spending path.
            #[derive(Default)]
            struct RawPkhProvider {
                ecdsa: BTreeMap<hash160::Hash, PublicKey>,
                tap: BTreeMap<(hash160::Hash, TapLeafHash), XOnlyPublicKey>,
            }

            impl AssetProvider<DefiniteDescriptorKey> for RawPkhProvider {
                fn provider_lookup_raw_pkh_ecdsa_sig(
                    &self,
                    pkh: &hash160::Hash,
                ) -> Option<bitcoin::PublicKey> {
                    self.ecdsa.get(pkh).copied()
                }

                fn provider_lookup_raw_pkh_tap_leaf_script_sig(
                    &self,
                    pkh: &(hash160::Hash, TapLeafHash),
                ) -> Option<(XOnlyPublicKey, usize)> {
                    self.tap.get(pkh).map(|pk| (*pk, 64))
                }
            }

            #[test]
            fn input_ecdsa_pkh_hash_resolves_origin() {
                let secp = Secp256k1::new();
                let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
                let xpub = Xpub::from_priv(&secp, &xpriv);
                let key = DefiniteDescriptorKey::from_str(&format!("{}/0/2", xpub)).unwrap();
                let hash = key.to_pubkeyhash(SigType::Ecdsa);
                let descriptor = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                    "wsh(or_i(pk({}),c:expr_raw_pkh({})))",
                    key, hash
                ))
                .unwrap();
                // The `pk` branch is unavailable and the raw-pkh branch resolvable, so the plan's
                // template contains only hash placeholders: any derivation written must come from
                // resolving the hash placeholder back to `key`.
                let provider = RawPkhProvider {
                    ecdsa: BTreeMap::from([(hash, key.to_public_key())]),
                    tap: BTreeMap::new(),
                };

                let input = Input::from_plan(&out_point(), &descriptor.plan(&provider).unwrap());

                assert_eq!(
                    input.bip32_derivations.get(&key.to_public_key()),
                    Some(&(key.master_fingerprint(), DerivationPath::from_str("m/0/2").unwrap()))
                );
                assert!(input.witness_script.is_some());
            }

            #[test]
            fn input_unresolvable_pkh_hash_is_skipped() {
                let hash = hash160::Hash::from_byte_array([1u8; 20]);
                // The descriptor contains no keys, so the hash cannot resolve to any of them.
                let descriptor = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                    "wsh(c:expr_raw_pkh({}))",
                    hash
                ))
                .unwrap();
                let provider = RawPkhProvider {
                    ecdsa: BTreeMap::from([(hash, PublicKey::from_slice(&[2u8; 33]).unwrap())]),
                    tap: BTreeMap::new(),
                };

                let input = Input::from_plan(&out_point(), &descriptor.plan(&provider).unwrap());

                assert!(input.bip32_derivations.is_empty());
                assert!(input.witness_script.is_some());
            }

            #[test]
            fn input_tr_pkh_hash_resolves_tap_origin() {
                let secp = Secp256k1::new();
                let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
                let xpub = Xpub::from_priv(&secp, &xpriv);
                let internal_key =
                    DefiniteDescriptorKey::from_str(&format!("{}/0/1", xpub)).unwrap();
                let key = DefiniteDescriptorKey::from_str(&format!("{}/0/2", xpub)).unwrap();
                let hash = key.to_pubkeyhash(SigType::Schnorr);

                let pk_leaf =
                    Miniscript::<DefiniteDescriptorKey, Tap>::from_str(&format!("pk({})", key))
                        .unwrap();
                let raw_leaf = Miniscript::<DefiniteDescriptorKey, Tap>::from_str_ext(
                    &format!("c:expr_raw_pkh({})", hash),
                    &ExtParams::allow_all(),
                )
                .unwrap();
                let tree =
                    TapTree::combine(TapTree::leaf(pk_leaf), TapTree::leaf(raw_leaf)).unwrap();
                let descriptor = Descriptor::Tr(Tr::new(internal_key, Some(tree)).unwrap());

                // The raw-pkh leaf's hash, as the planner will look it up.
                let Descriptor::Tr(tr) = &descriptor else { unreachable!("taproot descriptor") };
                let leaf_hash = tr
                    .spend_info()
                    .leaves()
                    .find(|leaf| leaf.miniscript().to_string().contains("expr_raw_pkh"))
                    .expect("raw pkh leaf must exist")
                    .leaf_hash();

                let mut provider = RawPkhProvider::default();
                provider.tap.insert((hash, leaf_hash), key.to_x_only_pubkey());

                let input = Input::from_plan(&out_point(), &descriptor.plan(&provider).unwrap());

                assert!(input.tap_internal_key.is_none());
                assert!(input.tap_merkle_root.is_some());
                // The planned leaf hash is included so the signer discovers which leaf to sign for.
                assert_eq!(
                    input.tap_key_origins.get(&key.to_x_only_pubkey()),
                    Some(&(
                        Vec::from([leaf_hash]),
                        (key.master_fingerprint(), DerivationPath::from_str("m/0/2").unwrap())
                    ))
                );
                assert_eq!(input.tap_scripts.len(), 1);
                // Raw taproot pkh templates also contain a `PubkeyHash` placeholder, which must not
                // produce an ECDSA derivation.
                assert!(input.bip32_derivations.is_empty());
            }
        }

        #[test]
        fn input_writes_time_based_timelock() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                "wsh(and_v(v:pk({}/0/0),after(500000001)))",
                xpub
            ))
            .unwrap();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();
            let time = absolute::Time::from_consensus(500_000_001).unwrap();
            let assets = assets.after(absolute::LockTime::from(time));

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            assert_eq!(input.min_time, Some(time));
            assert_eq!(input.min_height, None);
            // The finalizer's `check_after` requires a non-final sequence.
            assert_eq!(input.sequence, Some(Sequence::ENABLE_LOCKTIME_NO_RBF));
            assert!(input.witness_script.is_some());
        }

        #[test]
        fn input_height_zero_lock_time_is_dropped() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor =
                Descriptor::<DefiniteDescriptorKey>::from_str(&format!("wpkh({}/0/0)", xpub))
                    .unwrap();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();
            let mut plan = descriptor.plan(&assets).unwrap();
            // Height 0 is a valid consensus lock time but is not representable in BIP-370;
            // descriptor planning never produces it, but the field is public.
            plan.absolute_timelock = Some(absolute::LockTime::ZERO);

            let input = Input::from_plan(&out_point(), &plan);

            assert_eq!(input.min_height, None);
            assert_eq!(input.min_time, None);
        }

        #[test]
        fn input_sh_wsh_writes_both_scripts() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                "sh(wsh(pk({}/0/0)))",
                xpub
            ))
            .unwrap();
            let Descriptor::Sh(sh) = &descriptor else { unreachable!("sh descriptor") };
            let ShInner::Wsh(wsh) = sh.as_inner() else { unreachable!("wsh inner") };
            let expected_witness = wsh.inner_script();
            let expected_redeem = expected_witness.to_p2wsh();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            assert_eq!(input.witness_script, Some(expected_witness));
            assert_eq!(input.redeem_script, Some(expected_redeem));
            assert_eq!(input.bip32_derivations.len(), 1);
        }

        #[test]
        fn input_sh_wpkh_writes_redeem_script() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor =
                Descriptor::<DefiniteDescriptorKey>::from_str(&format!("sh(wpkh({}/0/0))", xpub))
                    .unwrap();
            let Descriptor::Sh(sh) = &descriptor else { unreachable!("sh descriptor") };
            let expected_redeem = sh.inner_script();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            assert_eq!(input.redeem_script, Some(expected_redeem));
            assert!(input.redeem_script.as_ref().unwrap().is_p2wpkh());
            assert_eq!(input.witness_script, None);
            assert_eq!(input.bip32_derivations.len(), 1);
        }

        #[test]
        fn input_sh_sortedmulti_writes_redeem_script() {
            let secp = Secp256k1::new();
            let xpriv = Xpriv::new_master(Network::Bitcoin, &[9u8; 32]).unwrap();
            let xpub = Xpub::from_priv(&secp, &xpriv);
            let descriptor = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                "sh(sortedmulti(1,{}/0/1,{}/0/2))",
                xpub, xpub
            ))
            .unwrap();
            let Descriptor::Sh(sh) = &descriptor else { unreachable!("sh descriptor") };
            let expected_redeem = sh.inner_script();
            let assets: Assets = descriptor.iter_pk().map(DescriptorPublicKey::from).collect();

            let input = Input::from_plan(&out_point(), &descriptor.plan(&assets).unwrap());

            assert_eq!(input.redeem_script, Some(expected_redeem));
            assert_eq!(input.witness_script, None);
        }
    }
}
