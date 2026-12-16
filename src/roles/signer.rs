// SPDX-License-Identifier: CC0-1.0

//! The BIP-370 Signer role.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::fmt;
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::collections::{HashMap, HashSet};

use bitcoin::bip32::{self, KeySource, Xpriv};
use bitcoin::key::{Keypair, TapTweak};
use bitcoin::secp256k1::{schnorr, Message, Secp256k1, Signing};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache};
use bitcoin::{
    ecdsa, taproot, PrivateKey, PublicKey, ScriptBuf, TapLeafHash, TapSighashType, Transaction,
    TxOut, Txid, XOnlyPublicKey,
};
#[cfg(feature = "miniscript")]
use miniscript::descriptor::Wildcard;

use crate::error::write_err;
use crate::psbt::{OutputType, Psbt, ResolvedPsbt};
#[cfg(feature = "miniscript")]
use crate::roles::{FinalizeError, Finalizer};
use crate::{FundingUtxoError, PsbtSighashType, SignError};

/// Implements the BIP-370 Signer role.
///
/// A [`Signer`] owns the [`Psbt`] and produces signatures through [`SigningSet`]s
/// that it creates. Signatures are produced without mutating the PSBT; call
/// [`apply`](Self::apply) to write them.
#[derive(Debug)]
pub struct Signer {
    psbt: ResolvedPsbt,
}

impl Signer {
    /// Creates a `Signer` that owns `psbt`.
    ///
    /// # Errors
    ///
    /// Returns [`SignError::MissingOutputScript`] on the first output with a 0-byte script pubkey.
    pub fn new(psbt: ResolvedPsbt) -> Result<Self, SignError> {
        if let Some(index) = psbt.outputs.iter().position(|output| output.script_pubkey.is_empty())
        {
            return Err(SignError::MissingOutputScript { index });
        }

        Ok(Self { psbt })
    }

    /// Returns this PSBT's unique identification.
    pub fn id(&self) -> Txid { self.psbt.id() }

    /// Builds a [`SigningSet`] for `indexes` with full verification and fee-burn safety checks.
    ///
    /// Runs full verification on each indexed input: funding UTXO consistency,
    /// script matching, taproot key verification, sighash agreement.
    ///
    /// **Fee-burn safety** requires one of two conditions across the whole PSBT:
    ///
    /// 1. At least one input in `indexes` is P2TR with a non-[`ANYONECANPAY`] sighash
    ///    *and* carries its own [`non_witness_utxo`]. The [`non_witness_utxo`]
    ///    authenticates the input's amount and scriptPubKey (so it is genuinely a
    ///    P2TR spend whose signature must be broadcast); the BIP-341 sighash then
    ///    commits to *all* input amounts, so a forged value on any other input
    ///    invalidates the P2TR signature. [`sign`](SigningSet::sign) enforces that
    ///    this input actually produces a signature.
    /// 2. Every input carries a [`non_witness_utxo`] so each value can be
    ///    cryptographically verified independently.
    ///
    /// [`ANYONECANPAY`]: crate::PsbtSighashType::is_anyone_can_pay
    /// [`non_witness_utxo`]: crate::Input::non_witness_utxo
    pub fn signing_set(
        &self,
        indexes: impl IntoIterator<Item = usize>,
    ) -> Result<SigningSet<'_>, SignError> {
        let set = self.signing_set_unchecked(indexes)?;

        let protected = set.inputs.iter().any(|si| {
            matches!(si.output_type, OutputType::Tr)
                && !si.sighash_ty.is_anyone_can_pay()
                && self.psbt.inputs[si.index].non_witness_utxo.is_some()
        });
        if !protected {
            for input in &self.psbt.inputs {
                if input.non_witness_utxo.is_none() {
                    return Err(SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo));
                }
                // Verify the non_witness_utxo actually commits to the prevout and is
                // internally consistent (txid match, utxo agreement, vout in bounds).
                input.funding_utxo().map_err(SignError::FundingUtxo)?;
            }
        }

        Ok(set)
    }

    /// Builds a [`SigningSet`] for `indexes` **without** fee-burn safety checks.
    ///
    /// Only use when you have externally verified all amounts for input UTXOs or you accept the
    /// fee-burn risk.
    ///
    /// Still runs structural validation on each input (UTXO presence, sighash
    /// bounds, script code availability).
    ///
    /// [`non_witness_utxo`]: crate::Input::non_witness_utxo
    pub fn signing_set_unchecked(
        &self,
        indexes: impl IntoIterator<Item = usize>,
    ) -> Result<SigningSet<'_>, SignError> {
        let inputs = indexes
            .into_iter()
            .map(|i| SignableInput::new(&self.psbt, i))
            .collect::<Result<_, _>>()?;

        Ok(SigningSet { signer: self, inputs, grind: Grind::LowR })
    }

    /// Builds a [`SigningSet`] for **all** inputs with fee-burn safety checks.
    pub fn signing_all(&self) -> Result<SigningSet<'_>, SignError> {
        self.signing_set(0..self.psbt.inputs.len())
    }

    /// Builds a [`SigningSet`] for **all** inputs without fee-burn safety checks.
    pub fn signing_all_unchecked(&self) -> Result<SigningSet<'_>, SignError> {
        self.signing_set_unchecked(0..self.psbt.inputs.len())
    }

    /// Writes signatures produced by a [`SigningSet`] into the [`Psbt`], returning the
    /// [`Signer`] for chaining.
    ///
    /// Clears `PSBT_GLOBAL_TX_MODIFIABLE` for each input signed.
    ///
    /// Fails on the first entry whose index is out of bounds (only possible for signatures created
    /// for a different [`Psbt`]). Empty entries are accepted and skipped, this guards against
    /// hand-constructed [`InputSigs`] but is unreachable via [`sign`](SigningSet::sign).
    pub fn apply(mut self, sigs: impl IntoIterator<Item = InputSigs>) -> Result<Self, SignError> {
        // Collect and validate all indices before mutating anything.
        // This ensures a failed apply has no partial side-effects.
        let sigs: Vec<InputSigs> = sigs.into_iter().collect();
        for entry in &sigs {
            let _ = self
                .psbt
                .inner
                .checked_input_mut(entry.index)
                .map_err(SignError::IndexOutOfBounds)?;
        }

        for InputSigs { index, signatures } in sigs {
            if signatures.is_empty() {
                continue;
            }

            let sighash_ty = match &signatures {
                TypedSigs::Ecdsa(sigs) =>
                    PsbtSighashType::from(sigs.first().expect("non-empty").1.sighash_type),
                TypedSigs::Taproot(sigs) =>
                    PsbtSighashType::from(sigs.first().expect("non-empty").1.sighash_type),
            };

            {
                let psbt_input = self
                    .psbt
                    .inner
                    .checked_input_mut(index)
                    .expect("index validated in first pass");
                match signatures {
                    TypedSigs::Ecdsa(sigs) =>
                        for (pk, sig) in sigs {
                            psbt_input.partial_sigs.insert(pk, sig);
                        },
                    TypedSigs::Taproot(sigs) =>
                        for (tap_key_material, sig) in sigs {
                            match tap_key_material {
                                TapKeyMaterial::KeyPath(_) => {
                                    let _ = psbt_input.tap_key_sig.insert(sig);
                                }
                                TapKeyMaterial::ScriptPath(key_material) => {
                                    psbt_input.tap_script_sigs.insert(key_material, sig);
                                }
                            }
                        },
                }
            }

            self.psbt.inner.clear_tx_modifiable(sighash_ty);
        }

        Ok(self)
    }

    /// Transitions to the [`Finalizer`] role.
    ///
    /// The PSBT must have had signatures applied via [`apply`](Self::apply) before this is called;
    /// otherwise the [`Finalizer`] may reject the PSBT for missing signatures or sighash mismatches.
    #[cfg(feature = "miniscript")]
    pub fn finalizer(self) -> Result<Finalizer, FinalizeError> { Finalizer::new(self.psbt) }

    /// Returns the inner [`Psbt`].
    pub fn psbt(self) -> Psbt { self.psbt.into_psbt() }

    fn sign_one<C, K>(
        &self,
        cache: &mut SighashCache<Transaction>,
        input: &SignableInput<'_>,
        grind: Grind,
        keys: &K,
        secp: &Secp256k1<C>,
        sign_schnorr: &mut impl FnMut(&Message, &Keypair) -> Result<schnorr::Signature, SignError>,
    ) -> Result<InputSigs, SignError>
    where
        C: Signing,
        K: GetKey,
    {
        match input.output_type {
            OutputType::Tr => self.taproot_signatures(cache, input, keys, secp, sign_schnorr),
            _ => self.ecdsa_signatures(cache, input, grind, keys, secp),
        }
    }

    fn ecdsa_signatures<C, K>(
        &self,
        cache: &mut SighashCache<Transaction>,
        input: &SignableInput<'_>,
        grind: Grind,
        keys: &K,
        secp: &Secp256k1<C>,
    ) -> Result<InputSigs, SignError>
    where
        C: Signing,
        K: GetKey,
    {
        let mut signatures = Vec::new();
        let psbt_input = self.psbt.checked_input(input.index).expect("index validated above");
        let (msg, sighash_type) = Self::ecdsa_sighash(cache, input);

        for (pk, key_source) in &psbt_input.bip32_derivations {
            let sk =
                if let Ok(Some(sk)) = keys.get_key(&KeyRequest::Bip32(key_source.clone()), secp) {
                    sk
                } else if let Ok(Some(sk)) = keys.get_key(&KeyRequest::Pubkey(*pk), secp) {
                    sk
                } else {
                    continue;
                };

            if sk.public_key(secp) != *pk {
                continue;
            }

            let signature = match grind {
                Grind::LowR => secp.sign_ecdsa_low_r(&msg, &sk.inner),
                Grind::TwoBytes => secp.sign_ecdsa_grind_r(&msg, &sk.inner, 2),
                Grind::ThreeBytes => secp.sign_ecdsa_grind_r(&msg, &sk.inner, 3),
            };
            let sig = ecdsa::Signature { signature, sighash_type };
            signatures.push((sk.public_key(secp), sig));
        }

        Ok(InputSigs { index: input.index, signatures: TypedSigs::Ecdsa(signatures) })
    }

    fn ecdsa_sighash(
        cache: &mut SighashCache<Transaction>,
        input: &SignableInput<'_>,
    ) -> (Message, EcdsaSighashType) {
        let ecdsa_ty = input.sighash_ty.ecdsa_hash_ty().expect("sighash type validated above");
        let sighash = match input.output_type {
            OutputType::Bare | OutputType::Sh => Message::from(
                cache
                    .legacy_signature_hash(input.index, &input.script_code, ecdsa_ty.to_u32())
                    .expect("input index in bounds"),
            ),
            OutputType::Wpkh | OutputType::ShWpkh => Message::from(
                cache
                    .p2wpkh_signature_hash(
                        input.index,
                        &input.script_code,
                        input.prevout.value,
                        ecdsa_ty,
                    )
                    .expect("standard sighash type"),
            ),
            OutputType::Wsh | OutputType::ShWsh => Message::from(
                cache
                    .p2wsh_signature_hash(
                        input.index,
                        &input.script_code,
                        input.prevout.value,
                        ecdsa_ty,
                    )
                    .expect("standard sighash type"),
            ),
            OutputType::Tr => unreachable!("Tr handled in the Schnorr arm above"),
        };
        (sighash, ecdsa_ty)
    }

    fn taproot_signatures<C, K>(
        &self,
        cache: &mut SighashCache<Transaction>,
        input: &SignableInput<'_>,
        keys: &K,
        secp: &Secp256k1<C>,
        sign_schnorr: &mut impl FnMut(&Message, &Keypair) -> Result<schnorr::Signature, SignError>,
    ) -> Result<InputSigs, SignError>
    where
        C: Signing,
        K: GetKey,
    {
        let mut signatures = Vec::new();
        let psbt_input = self.psbt.checked_input(input.index).expect("index validated above");
        for (&xonly, (leaf_hashes, key_source)) in &psbt_input.tap_key_origins {
            let sk = if let Ok(Some(secret_key)) =
                keys.get_key(&KeyRequest::Bip32(key_source.clone()), secp)
            {
                secret_key
            } else if let Ok(Some(sk)) = keys.get_key(&KeyRequest::XOnlyPubkey(xonly), secp) {
                sk
            } else {
                continue;
            };

            if sk.inner.x_only_public_key(secp).0 != xonly {
                continue;
            }

            // key path spend
            if let Some(internal_key) = psbt_input.tap_internal_key {
                if internal_key == xonly
                    && leaf_hashes.is_empty()
                    && psbt_input.tap_key_sig.is_none()
                {
                    let secp = &Secp256k1::new();
                    let key_pair = Keypair::from_secret_key(secp, &sk.inner)
                        .tap_tweak(secp, psbt_input.tap_merkle_root)
                        .to_keypair();

                    let (msg, sighash_type) = self.taproot_sighash(cache, input, None)?;
                    let signature = sign_schnorr(&msg, &key_pair)?;

                    let sig = taproot::Signature { signature, sighash_type };

                    signatures.push((TapKeyMaterial::KeyPath(internal_key), sig));
                }
            }

            // script path spend
            if let Some((leaf_hashes, _)) = psbt_input.tap_key_origins.get(&xonly) {
                let leaf_hashes = leaf_hashes
                    .iter()
                    .filter(|lh| !psbt_input.tap_script_sigs.contains_key(&(xonly, **lh)))
                    .cloned()
                    .collect::<Vec<_>>();

                if !leaf_hashes.is_empty() {
                    let key_pair = Keypair::from_secret_key(secp, &sk.inner);

                    for lh in leaf_hashes {
                        let (msg, sighash_type) = self.taproot_sighash(cache, input, Some(lh))?;

                        let signature = sign_schnorr(&msg, &key_pair)?;

                        let sig = taproot::Signature { signature, sighash_type };
                        signatures.push((TapKeyMaterial::ScriptPath((xonly, lh)), sig));
                    }
                }
            }
        }
        Ok(InputSigs { index: input.index, signatures: TypedSigs::Taproot(signatures) })
    }

    fn taproot_sighash(
        &self,
        cache: &mut SighashCache<Transaction>,
        input: &SignableInput<'_>,
        leaf_hash: Option<TapLeafHash>,
    ) -> Result<(Message, TapSighashType), SignError> {
        let tap_ty = input
            .sighash_ty
            .taproot_hash_ty()
            .expect("sighash type validated when the signable input was created");
        let all_prevouts: Vec<&TxOut>;
        let prev_outs = if matches!(
            tap_ty,
            TapSighashType::AllPlusAnyoneCanPay
                | TapSighashType::NonePlusAnyoneCanPay
                | TapSighashType::SinglePlusAnyoneCanPay
        ) {
            Prevouts::One(input.index, input.prevout)
        } else {
            all_prevouts = self
                .psbt
                .inputs
                .iter()
                .map(|i| i.funding_utxo().map_err(SignError::FundingUtxo))
                .collect::<Result<_, _>>()?;
            Prevouts::All(&all_prevouts)
        };

        let sighash = if let Some(leaf_hash) = leaf_hash {
            cache
                .taproot_script_spend_signature_hash(input.index, &prev_outs, leaf_hash, tap_ty)
                .expect("input index in bounds (checked above)")
        } else {
            cache
                .taproot_key_spend_signature_hash(input.index, &prev_outs, tap_ty)
                .expect("prevout slice is complete, input index in bounds (checked above)")
        };
        Ok((Message::from(sighash), tap_ty))
    }
}

/// How many extra bytes to grind off ECDSA signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Grind {
    /// Grind until low-R, saving 1 byte (about 2 attempts/sig).
    LowR,
    /// Grind until 69-byte DER (about 256 attempts/sig).
    TwoBytes,
    /// Grind until 68-byte DER (about 44_000 attempts/sig).
    ThreeBytes,
}

/// A set of validated inputs ready to sign, with grind tweaks.
///
/// Created by [`Signer::signing_set`] or [`Signer::signing_set_unchecked`],
/// tied to the signer that created it. Call [`sign`](Self::sign) or, with the
/// `rand` feature, `sign_with_rng` to produce signatures, then [`Signer::apply`]
/// to write them.
#[derive(Debug, Clone)]
pub struct SigningSet<'a> {
    signer: &'a Signer,
    inputs: Vec<SignableInput<'a>>,
    grind: Grind,
}

impl<'a> SigningSet<'a> {
    /// Produces signatures for every input in this set.
    ///
    /// Builds a fresh [`SighashCache`] from the unsigned transaction, then signs
    /// each input with every key `keys` yields for its derivations. Every input
    /// in the set must produce at least one signature; otherwise
    /// [`NotSigned`](SignError::NotSigned) is returned.
    ///
    /// ECDSA signatures honor the grind setting. Taproot signatures are not ground.
    pub fn sign<C, K>(&self, keys: &K, secp: &Secp256k1<C>) -> Result<Vec<InputSigs>, SignError>
    where
        C: Signing,
        K: GetKey,
    {
        self.sign_internal(keys, secp, |msg, key_pair| {
            #[cfg(all(feature = "rand", feature = "std"))]
            let signature = secp.sign_schnorr(msg, key_pair);
            #[cfg(not(all(feature = "rand", feature = "std")))]
            let signature = secp.sign_schnorr_no_aux_rand(msg, key_pair);
            Ok(signature)
        })
    }

    /// Signs like [`Self::sign`], using 32 fresh bytes from `rng` for each new Schnorr signature.
    ///
    /// ECDSA signatures and existing Taproot signatures consume no randomness.
    /// Available with the `rand` feature, including in `no_std` builds.
    /// [`Self::sign`] uses an internal RNG only when both `rand` and `std` are enabled.
    ///
    /// # Errors
    ///
    /// In addition to the errors from [`Self::sign`], returns [`SignError::RandomnessUnavailable`]
    /// if `rng` fails. No signatures are returned on failure.
    #[cfg(feature = "rand")]
    pub fn sign_with_rng<C, K, R>(
        &self,
        keys: &K,
        secp: &Secp256k1<C>,
        rng: &mut R,
    ) -> Result<Vec<InputSigs>, SignError>
    where
        C: Signing,
        K: GetKey,
        R: bitcoin::secp256k1::rand::RngCore + bitcoin::secp256k1::rand::CryptoRng + ?Sized,
    {
        self.sign_internal(keys, secp, |msg, key_pair| {
            let mut aux = [0u8; 32];
            rng.try_fill_bytes(&mut aux).map_err(|_| SignError::RandomnessUnavailable)?;
            Ok(secp.sign_schnorr_with_aux_rand(msg, key_pair, &aux))
        })
    }

    fn sign_internal<C, K>(
        &self,
        keys: &K,
        secp: &Secp256k1<C>,
        mut sign_schnorr: impl FnMut(&Message, &Keypair) -> Result<schnorr::Signature, SignError>,
    ) -> Result<Vec<InputSigs>, SignError>
    where
        C: Signing,
        K: GetKey,
    {
        let mut cache = SighashCache::new(self.signer.psbt.unsigned_tx());
        let mut results = Vec::with_capacity(self.inputs.len());
        let mut missing = Vec::new();

        for input in &self.inputs {
            let sig = self.signer.sign_one(
                &mut cache,
                input,
                self.grind,
                keys,
                secp,
                &mut sign_schnorr,
            )?;
            if sig.is_empty() {
                missing.push(input.index);
            }
            results.push(sig);
        }

        if !missing.is_empty() {
            return Err(SignError::NotSigned { indices: missing });
        }

        Ok(results)
    }

    /// Overrides the default low-R grind.
    pub fn with_grind(mut self, grind: Grind) -> Self {
        self.grind = grind;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SignableInput<'a> {
    index: usize,
    output_type: OutputType,
    prevout: &'a TxOut,
    script_code: ScriptBuf,
    sighash_ty: PsbtSighashType,
}

impl<'a> SignableInput<'a> {
    /// Validates that `index` points to a well-formed, internally consistent input whose
    /// scripts and keys match the funding output and whose sighash declarations agree.
    fn new(psbt: &'a ResolvedPsbt, index: usize) -> Result<Self, SignError> {
        let input = psbt.checked_input(index).map_err(SignError::IndexOutOfBounds)?;
        let prevout = input.funding_utxo().map_err(SignError::FundingUtxo)?;
        let output_type = input.output_type().map_err(|_| SignError::UnknownOutputType)?;

        if input.witness_utxo.is_some() && output_type.uses_legacy_signature() {
            return Err(SignError::NonWitnessSig);
        }

        // Redeem/witness script matching against the scriptPubKey.
        let spk = &prevout.script_pubkey;
        if let Some(ref redeem_script) = input.redeem_script {
            if ScriptBuf::new_p2sh(&redeem_script.script_hash()) != *spk {
                return Err(SignError::RedeemScriptMismatch);
            }
        }
        if let Some(ref witness_script) = input.witness_script {
            match output_type {
                OutputType::Wsh if ScriptBuf::new_p2wsh(&witness_script.wscript_hash()) != *spk => {
                    return Err(SignError::WitnessScriptMismatchWsh);
                }
                OutputType::ShWsh =>
                    if let Some(ref redeem_script) = input.redeem_script {
                        if ScriptBuf::new_p2wsh(&witness_script.wscript_hash()) != *redeem_script
                            || ScriptBuf::new_p2sh(&redeem_script.script_hash()) != *spk
                        {
                            return Err(SignError::WitnessScriptMismatchShWsh);
                        }
                    },
                _ => (),
            }
        }

        // The declared taproot key material must produce the output key committed to by the
        // prevout's scriptPubKey.
        if matches!(output_type, OutputType::Tr) {
            if let Some(internal_key) = input.tap_internal_key {
                let secp = Secp256k1::verification_only();
                let output_key = ScriptBuf::new_p2tr(&secp, internal_key, input.tap_merkle_root);
                if output_key != *spk {
                    return Err(SignError::TaprootInternalKeyMismatch);
                }
            }
        }

        // The sighash type a new signature should use.
        let sighash_ty = match input.sighash_type {
            None if matches!(output_type, OutputType::Tr) =>
                PsbtSighashType::from(TapSighashType::Default),
            None => PsbtSighashType::ALL,
            Some(ty) => ty,
        };

        // SIGHASH_SINGLE without a matching output.
        if sighash_ty.is_single() && index >= psbt.outputs.len() {
            return Err(SignError::SighashSingleMissingOutput);
        }

        // Existing signatures' sighash types must agree with the expected one.
        let mismatch = |s: PsbtSighashType| s != sighash_ty;
        let has_mismatch =
            input.tap_key_sig.is_some_and(|sig| mismatch(PsbtSighashType::from(sig.sighash_type)))
                || input
                    .tap_script_sigs
                    .values()
                    .any(|sig| mismatch(PsbtSighashType::from(sig.sighash_type)))
                || input
                    .partial_sigs
                    .values()
                    .any(|sig| mismatch(PsbtSighashType::from(sig.sighash_type)));
        if has_mismatch {
            return Err(SignError::SighashMismatch);
        }

        let script_code = match output_type {
            OutputType::Bare | OutputType::Wpkh => prevout.script_pubkey.clone(),
            OutputType::Sh | OutputType::ShWpkh =>
                input.redeem_script.clone().ok_or(SignError::MissingRedeemScript)?,
            OutputType::Wsh | OutputType::ShWsh =>
                input.witness_script.clone().ok_or(SignError::MissingWitnessScript)?,
            OutputType::Tr => ScriptBuf::new(),
        };

        match output_type {
            OutputType::Tr => {
                input.taproot_hash_ty().map_err(|_| SignError::InvalidSighashType)?;
            }
            _ => {
                input.ecdsa_hash_ty().map_err(|_| SignError::InvalidSighashType)?;
            }
        }

        Ok(SignableInput { index, output_type, prevout, script_code, sighash_ty })
    }
}

/// The taproot key material the signature is associated with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TapKeyMaterial {
    /// The signature was created for key path spending.
    KeyPath(XOnlyPublicKey),
    /// The signature was created for script path spending.
    ScriptPath((XOnlyPublicKey, TapLeafHash)),
}

/// The signatures, with the public key material associated with it, differentiated by algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TypedSigs {
    /// ECDSA (legacy and segwit v0) inputs.
    Ecdsa(Vec<(PublicKey, ecdsa::Signature)>),
    /// Taproot inputs.
    Taproot(Vec<(TapKeyMaterial, taproot::Signature)>),
}

/// Signatures for one input, produced by [`SigningSet::sign`] or, with the `rand`
/// feature, `SigningSet::sign_with_rng`. [`Signer::apply`] writes them into the [`Psbt`].
///
/// Always contains at least one signature. Both signing methods return
/// [`NotSigned`](SignError::NotSigned) if any input in the set produces none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputSigs {
    /// The input index these signatures are for.
    pub index: usize,
    /// The `(key material, signature)` pairs, one per key the key provider held for this input.
    pub signatures: TypedSigs,
}

impl TypedSigs {
    /// Returns `true` if there are no signatures.
    pub fn is_empty(&self) -> bool { self.len() == 0 }

    /// Returns the number of signatures produced. Can be zero.
    pub fn len(&self) -> usize {
        match &self {
            Self::Ecdsa(items) => items.len(),
            Self::Taproot(items) => items.len(),
        }
    }
}

impl InputSigs {
    /// Returns `true` if this input produced no signatures.
    pub fn is_empty(&self) -> bool { self.signatures.is_empty() }

    /// Returns the number of signatures produced for this input. Can be zero.
    pub fn len(&self) -> usize { self.signatures.len() }
}

/// Data required to call [`GetKey`] to get the private key to sign an input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRequest {
    /// Request a private key using the associated public key.
    Pubkey(PublicKey),
    /// Request a private key using BIP-32 fingerprint and derivation path.
    Bip32(KeySource),
    /// Request a private key using the associated x-only public key.
    XOnlyPubkey(XOnlyPublicKey),
}

/// Trait to get a private key from a key request, key is then used to sign an input.
pub trait GetKey {
    /// An error occurred while getting the key.
    type Error: core::fmt::Debug;

    /// Attempts to get the private key for `key_request`.
    ///
    /// # Returns
    /// - `Some(key)` if the key is found.
    /// - `None` if the key was not found but no error was encountered.
    /// - `Err` if an error was encountered while looking for the key.
    fn get_key<C: Signing>(
        &self,
        key_request: &KeyRequest,
        secp: &Secp256k1<C>,
    ) -> Result<Option<PrivateKey>, Self::Error>;
}

impl GetKey for Xpriv {
    type Error = GetKeyError;

    fn get_key<C: Signing>(
        &self,
        key_request: &KeyRequest,
        secp: &Secp256k1<C>,
    ) -> Result<Option<PrivateKey>, Self::Error> {
        match key_request {
            KeyRequest::Pubkey(_) | KeyRequest::XOnlyPubkey(_) => Err(GetKeyError::NotSupported),
            KeyRequest::Bip32((fingerprint, path)) => {
                let key = if self.fingerprint(secp) == *fingerprint {
                    let k = self.derive_priv(secp, path).map_err(GetKeyError::Bip32)?;
                    Some(k.to_priv())
                } else if self.parent_fingerprint == *fingerprint
                    && !path.is_empty()
                    && path[0] == self.child_number
                {
                    let k = self
                        .derive_priv(secp, &path[1..].iter().as_slice())
                        .map_err(GetKeyError::Bip32)?;
                    Some(k.to_priv())
                } else {
                    None
                };
                Ok(key)
            }
        }
    }
}

#[rustfmt::skip]
macro_rules! impl_get_key_for_set {
    ($set:ident) => {

impl GetKey for $set<Xpriv> {
    type Error = GetKeyError;

    fn get_key<C: Signing>(
        &self,
        key_request: &KeyRequest,
        secp: &Secp256k1<C>
    ) -> Result<Option<PrivateKey>, Self::Error> {
        // OK to stop at the first error because Xpriv::get_key() can only fail
        // if this isn't a KeyRequest::Bip32, which would fail for all Xprivs.
        self.iter()
            .find_map(|xpriv| xpriv.get_key(key_request, secp).transpose())
            .transpose()
    }
}}}

impl_get_key_for_set!(Vec);
impl_get_key_for_set!(BTreeSet);
#[cfg(feature = "std")]
impl_get_key_for_set!(HashSet);

#[rustfmt::skip]
macro_rules! impl_get_key_for_pubkey_map {
    ($map:ident) => {

impl GetKey for $map<PublicKey, PrivateKey> {
    type Error = GetKeyError;

    fn get_key<C: Signing>(
        &self,
        key_request: &KeyRequest,
        _secp: &Secp256k1<C>,
    ) -> Result<Option<PrivateKey>, Self::Error> {
        use $crate::bitcoin::secp256k1;

        match key_request {
            KeyRequest::Pubkey(pk) => Ok(self.get(&pk).cloned()),
            KeyRequest::XOnlyPubkey(xonly) => {
                let pubkey_even = xonly.public_key(secp256k1::Parity::Even).into();
                let key = self.get(&pubkey_even).cloned();

                if key.is_some() {
                    return Ok(key);
                }

                let pubkey_odd = xonly.public_key(secp256k1::Parity::Odd).into();
                if let Some(priv_key) = self.get(&pubkey_odd) {
                    let negated_priv_key  = priv_key.negate();
                    return Ok(Some(negated_priv_key));
                }

                Ok(None)
            },
            KeyRequest::Bip32(_) => Err(GetKeyError::NotSupported),
        }
    }
}}}
impl_get_key_for_pubkey_map!(BTreeMap);
#[cfg(feature = "std")]
impl_get_key_for_pubkey_map!(HashMap);

#[rustfmt::skip]
macro_rules! impl_get_key_for_xonly_map {
    ($map:ident) => {

impl GetKey for $map<XOnlyPublicKey, PrivateKey> {
    type Error = GetKeyError;

    fn get_key<C: Signing>(
        &self,
        key_request: &KeyRequest,
        secp: &Secp256k1<C>,
    ) -> Result<Option<PrivateKey>, Self::Error> {
        match key_request {
            KeyRequest::XOnlyPubkey(xonly) => Ok(self.get(xonly).cloned()),
            KeyRequest::Pubkey(pk) => {
                let (xonly, parity) = pk.inner.x_only_public_key();

                if let Some(mut priv_key) = self.get(&xonly).cloned() {
                    let computed_pk = priv_key.public_key(secp);
                    let (_, computed_parity) = computed_pk.inner.x_only_public_key();

                    if computed_parity != parity {
                        priv_key = priv_key.negate();
                    }

                    return Ok(Some(priv_key));
                }

                Ok(None)
            },
            KeyRequest::Bip32(_) => Err(GetKeyError::NotSupported),
        }
    }
}}}
impl_get_key_for_xonly_map!(BTreeMap);
#[cfg(feature = "std")]
impl_get_key_for_xonly_map!(HashMap);

#[cfg(feature = "miniscript")]
impl GetKey for miniscript::descriptor::KeyMap {
    type Error = GetKeyError;

    fn get_key<C: Signing>(
        &self,
        key_request: &KeyRequest,
        secp: &Secp256k1<C>,
    ) -> Result<Option<PrivateKey>, Self::Error> {
        Ok(self.clone().into_iter().find_map(|(_desc_pk, desc_sk)| -> Option<PrivateKey> {
            match desc_sk.get_key(key_request, secp) {
                Ok(Some(pk)) => Some(pk),
                // When looking up keys in a map, we eat errors on individual keys, on
                // the assumption that some other key in the map might not error.
                Ok(None) | Err(_) => None,
            }
        }))
    }
}

#[cfg(feature = "miniscript")]
impl GetKey for miniscript::descriptor::DescriptorSecretKey {
    type Error = GetKeyError;

    fn get_key<C: Signing>(
        &self,
        key_request: &KeyRequest,
        secp: &Secp256k1<C>,
    ) -> Result<Option<PrivateKey>, Self::Error> {
        match (self, key_request) {
            (Self::Single(single_priv), key_request) => {
                let sk = single_priv.key;
                let pk = sk.public_key(secp);
                let pubkey_map = BTreeMap::from([(pk, sk)]);
                pubkey_map.get_key(key_request, secp)
            }
            (Self::XPrv(descriptor_xkey), KeyRequest::Pubkey(public_key)) => {
                let xpriv = descriptor_xkey
                    .xkey
                    .derive_priv(secp, &descriptor_xkey.derivation_path)
                    .map_err(GetKeyError::Bip32)?;
                let pk = xpriv.private_key.public_key(secp);

                if public_key.inner.eq(&pk) {
                    Ok(Some(xpriv.to_priv()))
                } else {
                    Ok(None)
                }
            }
            (Self::XPrv(descriptor_xkey), KeyRequest::Bip32(key_source)) => {
                // A successful `matches()` already guarantees the requested key source's fingerprint equals our origin
                // (or, when there is no origin, the xkey's own) fingerprint.
                //
                // `xkey` is anchored at the origin, but the request path is master-relative, either:
                // - origin: strip the origin prefix and use the remaining suffix.
                // - no origin: use the full request path.
                let (_, full_path) = key_source;
                let derivation_path = match descriptor_xkey.matches(key_source, secp) {
                    Some(_) => match &descriptor_xkey.origin {
                        Some((_, origin_path)) => &full_path[origin_path.len()..],
                        None => full_path.as_ref(),
                    },
                    None => return Ok(None),
                };

                let last_step = full_path.as_ref().last();
                let request_matches_wildcard_hardening = match descriptor_xkey.wildcard {
                    Wildcard::None => true,
                    Wildcard::Unhardened => last_step.is_some_and(|step| step.is_normal()),
                    Wildcard::Hardened => last_step.is_some_and(|step| step.is_hardened()),
                };

                if !request_matches_wildcard_hardening {
                    return Err(GetKeyError::NotSupported);
                }

                Ok(Some(
                    descriptor_xkey
                        .xkey
                        .derive_priv(secp, &derivation_path)
                        .map_err(GetKeyError::Bip32)?
                        .to_priv(),
                ))
            }
            (Self::XPrv(_), KeyRequest::XOnlyPubkey(_)) => Err(GetKeyError::NotSupported),
            (desc_multi_sk @ Self::MultiXPrv(_), _) => {
                for desc_sk in &desc_multi_sk.clone().into_single_keys() {
                    // If any key is an error, then all of them will, so here we propagate errors
                    // with `?`.
                    if let Some(pk) = desc_sk.get_key(key_request, secp)? {
                        return Ok(Some(pk));
                    }
                }
                Ok(None)
            }
        }
    }
}

/// Errors when getting a key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GetKeyError {
    /// A bip32 error.
    Bip32(bip32::Error),
    /// The GetKey operation is not supported for this key request.
    NotSupported,
}

impl fmt::Display for GetKeyError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Bip32(ref e) => write_err!(f, "a bip32 error"; e),
            Self::NotSupported =>
                f.write_str("the GetKey operation is not supported for this key request"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for GetKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotSupported => None,
            Self::Bip32(ref e) => Some(e),
        }
    }
}

#[cfg(test)]
mod test {
    use alloc::vec;

    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::key::PublicKey;
    use bitcoin::script::Builder;
    use bitcoin::sighash::EcdsaSighashType;
    use bitcoin::transaction::Version;
    use bitcoin::{
        opcodes, taproot, Amount, OutPoint, ScriptBuf, Transaction, TxOut, XOnlyPublicKey,
    };

    use super::*;
    use crate::error::FundingUtxoError;
    use crate::global::Global;
    use crate::map::input::Input;
    use crate::map::output::Output;
    use crate::{Count, IndexOutOfBoundsError};

    /// Builds a single-input PSBT spending a P2WPKH output, with both witness and non-witness
    /// UTXOs set. Used as the base for the strict/trusted matrix below.
    fn wpkh_psbt() -> Psbt {
        let pubkey = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let script_pubkey = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().unwrap());
        let tx_out = TxOut { value: Amount::from_sat(1_000), script_pubkey };
        let funding_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![tx_out.clone()],
        };
        let out_point = OutPoint { txid: funding_tx.compute_txid(), vout: 0 };
        let mut input = Input::new(&out_point);
        input.witness_utxo = Some(tx_out);
        input.non_witness_utxo = Some(funding_tx);
        Psbt {
            global: {
                let mut g = Global::default();
                g.input_count = Count::from(1);
                g.output_count = Count::from(1);
                g
            },
            inputs: vec![input],
            outputs: vec![Output::new(TxOut {
                value: Amount::from_sat(900),
                script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
            })],
        }
    }

    /// Strip the non-witness UTXO to simulate a witness-only input (untrusted-inflatable).
    fn witness_only(psbt: &mut Psbt) { psbt.inputs[0].non_witness_utxo = None; }

    /// A strictly-verifiable single-input P2WPKH PSBT whose input's key is recorded in
    /// `bip32_derivations`, plus the matching key map (the PSBT's pubkey -> its private key).
    fn keyed_psbt() -> (Psbt, BTreeMap<PublicKey, PrivateKey>) {
        use bitcoin::key::PrivateKey;
        use bitcoin::secp256k1::SecretKey;
        use bitcoin::Network;

        let secp = Secp256k1::new();
        let priv_key =
            PrivateKey::new(SecretKey::from_slice(&[1u8; 32]).unwrap(), Network::Bitcoin);
        let pubkey = priv_key.public_key(&secp);
        let script_pubkey = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().unwrap());
        let tx_out = TxOut { value: Amount::from_sat(1_000), script_pubkey };
        let funding_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![tx_out.clone()],
        };
        let out_point = OutPoint { txid: funding_tx.compute_txid(), vout: 0 };
        let mut input = Input::new(&out_point);
        input.witness_utxo = Some(tx_out);
        input.non_witness_utxo = Some(funding_tx);
        input.bip32_derivations.insert(pubkey, bitcoin::bip32::KeySource::default());
        let psbt = Psbt {
            global: {
                let mut g = Global::default();
                g.input_count = Count::from(1);
                g.output_count = Count::from(1);
                g
            },
            inputs: vec![input],
            outputs: vec![Output::new(TxOut {
                value: Amount::from_sat(900),
                script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
            })],
        };
        let mut key_map: BTreeMap<PublicKey, PrivateKey> = BTreeMap::new();
        key_map.insert(pubkey, priv_key);
        (psbt, key_map)
    }

    /// A single-input P2TR key-path PSBT and the key map for its internal key.
    ///
    /// Include both `witness_utxo` and the full funding transaction so `signing_all`
    /// can verify the input amount.
    fn tr_psbt() -> (Psbt, BTreeMap<PublicKey, PrivateKey>) {
        use bitcoin::key::PrivateKey;
        use bitcoin::secp256k1::SecretKey;
        use bitcoin::Network;

        let secp = Secp256k1::new();
        let priv_key =
            PrivateKey::new(SecretKey::from_slice(&[1u8; 32]).unwrap(), Network::Bitcoin);
        let pubkey = priv_key.public_key(&secp);
        let xonly = pubkey.inner.x_only_public_key().0;
        let script_pubkey = ScriptBuf::new_p2tr(&Secp256k1::verification_only(), xonly, None);
        let tx_out = TxOut { value: Amount::from_sat(1_000), script_pubkey };
        let funding_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![tx_out.clone()],
        };
        let out_point = OutPoint { txid: funding_tx.compute_txid(), vout: 0 };
        let mut input = Input::new(&out_point);
        input.witness_utxo = Some(tx_out);
        input.non_witness_utxo = Some(funding_tx);
        input.tap_internal_key = Some(xonly);
        input.tap_key_origins.insert(xonly, (vec![], KeySource::default()));
        let psbt = Psbt {
            global: {
                let mut g = Global::default();
                g.input_count = Count::from(1);
                g.output_count = Count::from(1);
                g
            },
            inputs: vec![input],
            outputs: vec![Output::new(TxOut {
                value: Amount::from_sat(900),
                script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
            })],
        };
        let mut key_map: BTreeMap<PublicKey, PrivateKey> = BTreeMap::new();
        key_map.insert(pubkey, priv_key);
        (psbt, key_map)
    }

    /// Builds a single-input PSBT funding `tx_out`, with both witness and non-witness UTXOs set
    /// consistently.
    fn funded_psbt(tx_out: TxOut) -> Psbt {
        let funding_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![tx_out.clone()],
        };
        let out_point = OutPoint { txid: funding_tx.compute_txid(), vout: 0 };
        let mut input = Input::new(&out_point);
        input.witness_utxo = Some(tx_out);
        input.non_witness_utxo = Some(funding_tx);
        Psbt {
            global: {
                let mut g = Global::default();
                g.input_count = Count::from(1);
                g.output_count = Count::from(1);
                g
            },
            inputs: vec![input],
            outputs: vec![Output::new(TxOut {
                value: Amount::from_sat(900),
                script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
            })],
        }
    }

    fn single_input_psbt() -> Psbt {
        Psbt {
            global: {
                let mut g = Global::default();
                g.input_count = Count::from(1);
                g.output_count = Count::from(1);
                g
            },
            inputs: vec![Input::new(&OutPoint::null())],
            outputs: vec![Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
            })],
        }
    }

    fn two_inputs_one_output_psbt() -> Psbt {
        Psbt {
            global: {
                let mut g = Global::default();
                g.input_count = Count::from(2);
                g.output_count = Count::from(1);
                g
            },
            inputs: vec![Input::new(&OutPoint::null()), Input::new(&OutPoint::null())],
            outputs: vec![Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
            })],
        }
    }

    #[test]
    fn signer_rejects_empty_output_script() {
        let mut psbt = wpkh_psbt();
        psbt.outputs[0].script_pubkey = ScriptBuf::new();
        assert_eq!(
            Signer::new(psbt.try_resolve().unwrap()).unwrap_err(),
            SignError::MissingOutputScript { index: 0 }
        );
    }

    #[test]
    fn verify_rejects_witness_only_non_p2tr() {
        let mut psbt = wpkh_psbt();
        witness_only(&mut psbt);
        assert_eq!(
            Signer::new(psbt.try_resolve().unwrap()).unwrap().signing_set([0]).unwrap_err(),
            SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo)
        );
    }

    #[test]
    fn verify_rejects_witness_utxo_for_bare_output() {
        let pubkey = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let script_pubkey = ScriptBuf::new_p2pkh(&pubkey.pubkey_hash());
        let psbt = funded_psbt(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::NonWitnessSig)
        );
    }

    #[test]
    fn assume_checked_accepts_witness_only_non_p2tr() {
        let mut psbt = wpkh_psbt();
        witness_only(&mut psbt);
        assert!(SignableInput::new(&psbt.try_resolve().unwrap(), 0).is_ok());
    }

    #[test]
    fn assume_checked_still_rejects_mismatching_txid() {
        let mut psbt = wpkh_psbt();
        // Point the input at a different txid than its non-witness UTXO.
        psbt.inputs[0].previous_txid = OutPoint::null().txid;
        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::FundingUtxo(FundingUtxoError::MismatchingTxid))
        );
    }

    #[test]
    fn assume_checked_rejects_sighash_single_missing_output() {
        let mut psbt = wpkh_psbt();
        psbt.outputs.clear(); // no output at index 0
        psbt.global.output_count = Count::from(0);
        psbt.inputs[0].sighash_type = Some(EcdsaSighashType::Single.into());
        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::SighashSingleMissingOutput)
        );
    }

    #[test]
    fn verify_accepts_wsh_with_matching_witness_script() {
        let witness_script = Builder::new().push_opcode(opcodes::OP_TRUE).into_script();
        let script_pubkey = ScriptBuf::new_p2wsh(&witness_script.wscript_hash());
        let mut psbt = funded_psbt(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        psbt.inputs[0].witness_script = Some(witness_script);

        assert!(SignableInput::new(&psbt.try_resolve().unwrap(), 0).is_ok());
    }

    #[test]
    fn verify_rejects_wsh_with_wrong_witness_script() {
        let witness_script = Builder::new().push_opcode(opcodes::OP_TRUE).into_script();
        let wrong_witness_script = Builder::new().push_opcode(opcodes::OP_FALSE).into_script();
        let script_pubkey = ScriptBuf::new_p2wsh(&witness_script.wscript_hash());
        let mut psbt = funded_psbt(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        psbt.inputs[0].witness_script = Some(wrong_witness_script);

        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::WitnessScriptMismatchWsh)
        );
    }

    #[test]
    fn verify_rejects_shwsh_with_wrong_witness_script() {
        // The witness script must hash to the redeem script even when the redeem script
        // correctly hashes to the scriptPubKey: a single-sided mismatch still rejects.
        let real_witness_script = Builder::new().push_opcode(opcodes::OP_TRUE).into_script();
        let wrong_witness_script = Builder::new().push_opcode(opcodes::OP_FALSE).into_script();
        let redeem_script = ScriptBuf::new_p2wsh(&real_witness_script.wscript_hash());
        let script_pubkey = ScriptBuf::new_p2sh(&redeem_script.script_hash());
        let mut psbt = funded_psbt(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        psbt.inputs[0].redeem_script = Some(redeem_script);
        psbt.inputs[0].witness_script = Some(wrong_witness_script);

        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::WitnessScriptMismatchShWsh)
        );
    }

    #[test]
    fn verify_rejects_tap_key_sig_sighash_mismatch() {
        // A taproot key sig whose sighash type disagrees with the input's declared sighash
        // type, with no other signatures present.
        let xonly = XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap();
        let script_pubkey = ScriptBuf::new_p2tr(&Secp256k1::verification_only(), xonly, None);
        let mut psbt = single_input_psbt();
        psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        psbt.inputs[0].sighash_type = Some(PsbtSighashType::ALL);
        psbt.inputs[0].tap_key_sig = Some(taproot::Signature {
            signature: bitcoin::secp256k1::schnorr::Signature::from_slice(&[1u8; 64]).unwrap(),
            sighash_type: TapSighashType::None,
        });

        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::SighashMismatch)
        );
    }

    #[test]
    fn verify_rejects_partial_sig_sighash_mismatch() {
        // A partial sig whose sighash type disagrees with the input's declared sighash
        // type, with no other signatures present.
        let pubkey = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let script_pubkey = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().unwrap());
        let mut psbt = funded_psbt(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        psbt.inputs[0].sighash_type = Some(PsbtSighashType::ALL);
        psbt.inputs[0].partial_sigs.insert(
            pubkey,
            ecdsa::Signature {
                signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[1u8; 64]).unwrap(),
                sighash_type: EcdsaSighashType::None,
            },
        );

        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::SighashMismatch)
        );
    }

    #[test]
    fn verify_rejects_existing_sig_differing_from_default_sighash_type() {
        // Matches Bitcoin Core: with no declared type, existing signatures must use the default.
        let pubkey = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let script_pubkey = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().unwrap());
        let mut psbt = funded_psbt(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        psbt.inputs[0].partial_sigs.insert(
            pubkey,
            ecdsa::Signature {
                signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[1u8; 64]).unwrap(),
                sighash_type: EcdsaSighashType::None,
            },
        );

        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::SighashMismatch)
        );
    }

    #[test]
    fn assume_checked_accepts_sighash_single_with_output() {
        // SIGHASH_SINGLE with a matching output at the same index is accepted.
        let mut psbt = wpkh_psbt();
        psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(EcdsaSighashType::Single));

        assert!(SignableInput::new(&psbt.try_resolve().unwrap(), 0).is_ok());
    }

    #[test]
    fn assume_checked_accepts_taproot_default_sighash() {
        // An explicit SIGHASH_DEFAULT (0x00) is valid for taproot but non-standard for
        // ECDSA: the input must validate through the taproot sighash check.
        let xonly = XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap();
        let script_pubkey = ScriptBuf::new_p2tr(&Secp256k1::verification_only(), xonly, None);
        let mut psbt = single_input_psbt();
        psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        psbt.inputs[0].sighash_type = Some(PsbtSighashType::from(TapSighashType::Default));

        assert!(SignableInput::new(&psbt.try_resolve().unwrap(), 0).is_ok());
    }

    #[test]
    fn signable_input_reports_the_index_it_was_created_from() {
        let pubkey = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let script_pubkey = ScriptBuf::new_p2wpkh(&pubkey.wpubkey_hash().unwrap());
        let mut psbt = two_inputs_one_output_psbt();
        psbt.inputs[1].witness_utxo = Some(TxOut { value: Amount::from_sat(1_000), script_pubkey });

        assert!(SignableInput::new(&psbt.try_resolve().unwrap(), 1).is_ok());
    }

    #[test]
    fn sighash_matches_direct_computation() {
        // The signer's sighash must equal an independent SighashCache computation for the input.
        let signer = Signer::new(wpkh_psbt().try_resolve().unwrap()).unwrap();
        let mut cache = SighashCache::new(signer.psbt.unsigned_tx());
        let input = SignableInput::new(&signer.psbt, 0).unwrap();
        let (msg, ty) = Signer::ecdsa_sighash(&mut cache, &input);

        // Recompute independently from the input's (validated) funding UTXO.
        let utxo = signer.psbt.inputs[0].funding_utxo().unwrap();
        let mut cache2 = SighashCache::new(signer.psbt.unsigned_tx());
        let expected = cache2
            .p2wpkh_signature_hash(0, &utxo.script_pubkey, utxo.value, EcdsaSighashType::All)
            .unwrap();
        assert_eq!(msg, Message::from(expected));
        assert_eq!(ty, EcdsaSighashType::All);
    }

    #[test]
    fn taproot_input_sighash_is_schnorr() {
        use bitcoin::sighash::Prevouts;

        let xonly = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap();
        let script_pubkey = ScriptBuf::new_p2tr(&Secp256k1::verification_only(), xonly, None);
        let tx_out = TxOut { value: Amount::from_sat(1_000), script_pubkey };
        let funding_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![tx_out.clone()],
        };
        let out_point = OutPoint { txid: funding_tx.compute_txid(), vout: 0 };
        let mut input = Input::new(&out_point);
        input.witness_utxo = Some(tx_out.clone());
        input.non_witness_utxo = Some(funding_tx);
        let psbt = Psbt {
            global: {
                let mut g = Global::default();
                g.input_count = Count::from(1);
                g.output_count = Count::from(1);
                g
            },
            inputs: vec![input],
            outputs: vec![Output::new(TxOut {
                value: Amount::from_sat(900),
                script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
            })],
        };
        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let mut cache = SighashCache::new(signer.psbt.unsigned_tx());
        let input = SignableInput::new(&signer.psbt, 0).unwrap();
        let (msg, ty) = signer.taproot_sighash(&mut cache, &input, None).unwrap();

        // Recompute independently: key-path spend over the single prevout.
        let expected = cache
            .taproot_key_spend_signature_hash(0, &Prevouts::All(&[tx_out]), TapSighashType::Default)
            .unwrap();
        assert_eq!(msg, Message::from(expected));
        assert_eq!(ty, TapSighashType::Default);
    }

    #[test]
    fn witness_only_p2tr_is_rejected_without_non_witness_utxo() {
        // A witness-only P2TR input carries an unauthenticated amount, so it cannot
        // serve as the fee-burn protector for the strict `signing_set` path. Like any
        // other witness-only input, it is rejected when no P2TR input with its own
        // `non_witness_utxo` protects the transaction.
        let xonly = XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap();
        let script_pubkey = ScriptBuf::new_p2tr(&Secp256k1::verification_only(), xonly, None);
        let mut psbt = single_input_psbt();
        psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(1_000), script_pubkey });

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        assert_eq!(
            signer.signing_set([0]).unwrap_err(),
            SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo)
        );
    }

    #[test]
    fn sign_all_signs_taproot_script_path() {
        let secp = Secp256k1::new();
        let (mut psbt, key_map) = tr_psbt();

        // Turn the key-path input into a script-path input: the key is recorded for one leaf, so
        // the key-path branch (which requires empty leaf hashes) is skipped and the signature is
        // produced for the leaf.
        let xonly = psbt.inputs[0].tap_internal_key.unwrap();
        let leaf_hash = TapLeafHash::from_byte_array([1u8; 32]);
        psbt.inputs[0].tap_key_origins.insert(xonly, (vec![leaf_hash], KeySource::default()));

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp).unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].len(), 1);

        let psbt = signer.apply(sigs).unwrap().psbt();
        let sig = psbt.inputs[0].tap_script_sigs.get(&(xonly, leaf_hash)).expect("script-path sig");
        assert_eq!(sig.sighash_type, TapSighashType::Default);
    }

    #[test]
    fn verify_rejects_tap_script_sig_sighash_mismatch() {
        // A taproot script-path signature whose sighash type disagrees with the input's declared
        // sighash type, with no other signatures present.
        let xonly = XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap();
        let script_pubkey = ScriptBuf::new_p2tr(&Secp256k1::verification_only(), xonly, None);
        let mut psbt = single_input_psbt();
        psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        psbt.inputs[0].sighash_type = Some(PsbtSighashType::ALL);
        psbt.inputs[0].tap_script_sigs.insert(
            (xonly, TapLeafHash::from_byte_array([1u8; 32])),
            taproot::Signature {
                signature: bitcoin::secp256k1::schnorr::Signature::from_slice(&[1u8; 64]).unwrap(),
                sighash_type: TapSighashType::None,
            },
        );

        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::SighashMismatch)
        );
    }

    #[test]
    fn get_input_sigs_signs_anyonecanpay_taproot_standalone() {
        let secp = Secp256k1::new();
        let (mut psbt, key_map) = tr_psbt();
        // An ANYONECANPAY taproot sighash commits only to this input's prevout, so it is signable
        // standalone (SIGHASH_ALL plus ANYONECANPAY avoids the SINGLE output bound).
        psbt.inputs[0].sighash_type =
            Some(PsbtSighashType::from(TapSighashType::AllPlusAnyoneCanPay));

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp).unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].len(), 1);

        let psbt = signer.apply(sigs).unwrap().psbt();
        assert!(psbt.inputs[0].tap_key_sig.is_some());
    }

    #[cfg(feature = "rand")]
    mod rng {
        use bitcoin::secp256k1::rand::{CryptoRng, Error, RngCore};

        use super::*;

        // Supply one known block per signature and fail if the signer asks for more.
        struct TestRng(alloc::vec::IntoIter<[u8; 32]>);

        impl CryptoRng for TestRng {}

        impl RngCore for TestRng {
            fn next_u32(&mut self) -> u32 { unreachable!() }

            fn next_u64(&mut self) -> u64 { unreachable!() }

            fn fill_bytes(&mut self, _: &mut [u8]) { unreachable!() }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
                let error = core::num::NonZeroU32::new(Error::CUSTOM_START).unwrap();
                let block = self.0.next().ok_or(error)?;
                dest.copy_from_slice(&block);
                Ok(())
            }
        }

        #[test]
        fn key_path_uses_provided_randomness_and_skips_signed_inputs() {
            let secp = Secp256k1::new();
            let (psbt, keys) = tr_psbt();
            let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
            let mut rng = TestRng(vec![[42; 32], [43; 32]].into_iter());
            let set = signer.signing_all().unwrap();
            let sigs = set.sign_with_rng(&keys, &secp, &mut rng).unwrap();
            let mut cache = SighashCache::new(signer.psbt.unsigned_tx());
            let (msg, _) = signer.taproot_sighash(&mut cache, &set.inputs[0], None).unwrap();
            let sk = keys.values().next().unwrap();
            let key =
                Keypair::from_secret_key(&secp, &sk.inner).tap_tweak(&secp, None).to_keypair();
            let expected = secp.sign_schnorr_with_aux_rand(&msg, &key, &[42; 32]);

            // Change only the auxiliary randomness for the same message and key.
            let other = set.sign_with_rng(&keys, &secp, &mut rng).unwrap();
            let TypedSigs::Taproot(other) = &other[0].signatures else { panic!() };
            let other = other[0].1.signature;
            let signed = signer.apply(sigs).unwrap();
            let first = signed.psbt.inputs[0].tap_key_sig.unwrap().signature;
            assert_eq!(first, expected);
            let (output_key, _) = key.x_only_public_key();
            secp.verify_schnorr(&first, &msg, &output_key).unwrap();
            secp.verify_schnorr(&other, &msg, &output_key).unwrap();
            assert_ne!(&first.as_ref()[..32], &other.as_ref()[..32]);

            assert_eq!(
                signed.signing_all().unwrap().sign_with_rng(&keys, &secp, &mut rng),
                Err(SignError::NotSigned { indices: vec![0] })
            );
        }

        #[test]
        fn script_path_draws_per_leaf_and_fails_atomically() {
            let secp = Secp256k1::new();
            let (mut psbt, keys) = tr_psbt();
            let xonly = psbt.inputs[0].tap_internal_key.unwrap();
            let leaves =
                [TapLeafHash::from_byte_array([1; 32]), TapLeafHash::from_byte_array([2; 32])];
            psbt.inputs[0].tap_key_origins.insert(xonly, (leaves.to_vec(), KeySource::default()));
            let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
            let set = signer.signing_all().unwrap();
            let mut short = TestRng(vec![[1; 32]].into_iter());
            assert_eq!(
                set.sign_with_rng(&keys, &secp, &mut short),
                Err(SignError::RandomnessUnavailable)
            );
            assert!(signer.psbt.inputs[0].tap_script_sigs.is_empty());

            let blocks = [[3; 32], [4; 32]];
            let mut rng = TestRng(Vec::from(blocks).into_iter());
            let sigs = set.sign_with_rng(&keys, &secp, &mut rng).unwrap();
            let mut cache = SighashCache::new(signer.psbt.unsigned_tx());
            let key = Keypair::from_secret_key(&secp, &keys.values().next().unwrap().inner);
            let TypedSigs::Taproot(sigs) = &sigs[0].signatures else { panic!() };
            assert_eq!(sigs.len(), leaves.len());
            for ((leaf, aux), (material, sig)) in leaves.into_iter().zip(blocks).zip(sigs) {
                let (msg, _) =
                    signer.taproot_sighash(&mut cache, &set.inputs[0], Some(leaf)).unwrap();
                assert_eq!(*material, TapKeyMaterial::ScriptPath((xonly, leaf)));
                assert_eq!(sig.signature, secp.sign_schnorr_with_aux_rand(&msg, &key, &aux));
            }
        }

        #[test]
        fn script_path_draws_only_for_missing_leaves() {
            let secp = Secp256k1::new();
            let (mut psbt, keys) = tr_psbt();
            let xonly = psbt.inputs[0].tap_internal_key.unwrap();
            let signed = TapLeafHash::from_byte_array([1; 32]);
            let missing = TapLeafHash::from_byte_array([2; 32]);
            let input = &mut psbt.inputs[0];
            input.tap_key_origins.insert(xonly, (vec![signed, missing], KeySource::default()));
            let existing = taproot::Signature {
                signature: schnorr::Signature::from_slice(&[1; 64]).unwrap(),
                sighash_type: TapSighashType::Default,
            };
            input.tap_script_sigs.insert((xonly, signed), existing);

            let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
            let mut rng = TestRng(vec![[3; 32]].into_iter());
            let sigs = signer.signing_all().unwrap().sign_with_rng(&keys, &secp, &mut rng).unwrap();
            assert_eq!(rng.0.len(), 0);
            let TypedSigs::Taproot(leaves) = &sigs[0].signatures else { panic!() };
            assert_eq!(leaves.len(), 1);
            assert_eq!(leaves[0].0, TapKeyMaterial::ScriptPath((xonly, missing)));
            let applied = signer.apply(sigs).unwrap();
            assert_eq!(applied.psbt.inputs[0].tap_script_sigs[&(xonly, signed)], existing);
        }

        #[test]
        fn rng_failure_on_second_input_returns_no_signatures() {
            let secp = Secp256k1::new();
            let (mut psbt, keys) = tr_psbt();
            let mut second = psbt.inputs[0].clone();
            // Give the second input a distinct, verifiable funding transaction.
            let funding = second.non_witness_utxo.as_mut().unwrap();
            funding.version = Version::ONE;
            second.previous_txid = funding.compute_txid();
            psbt.inputs.push(second);
            psbt.global.input_count = Count::from(2);

            let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
            let set = signer.signing_all().unwrap();
            let mut short = TestRng(vec![[1; 32]].into_iter());
            assert_eq!(
                set.sign_with_rng(&keys, &secp, &mut short),
                Err(SignError::RandomnessUnavailable)
            );
            assert!(signer.psbt.inputs.iter().all(|input| input.tap_key_sig.is_none()));

            let mut rng = TestRng(vec![[1; 32], [2; 32]].into_iter());
            assert_eq!(set.sign_with_rng(&keys, &secp, &mut rng).unwrap().len(), 2);
        }

        #[test]
        fn ecdsa_does_not_use_rng() {
            let secp = Secp256k1::new();
            let (psbt, keys) = keyed_psbt();
            let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
            let set = signer.signing_all().unwrap();
            let mut rng = TestRng(vec![].into_iter());
            assert_eq!(
                set.sign_with_rng(&keys, &secp, &mut rng).unwrap(),
                set.sign(&keys, &secp).unwrap()
            );
        }
    }

    #[test]
    fn taproot_key_path_signature_verifies() {
        use bitcoin::sighash::Prevouts;

        let secp = Secp256k1::new();
        let (psbt, key_map) = tr_psbt();
        let tx_out = psbt.inputs[0].witness_utxo.clone().unwrap();

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp).unwrap();
        assert_eq!(sigs.len(), 1);
        let signature = match &sigs[0].signatures {
            TypedSigs::Taproot(sigs) => &sigs[0].1.signature,
            TypedSigs::Ecdsa(_) => panic!("taproot input must produce schnorr signatures"),
        };

        // Recompute the sighash independently and verify the signature against the tweaked output
        // key committed to by the prevout scriptPubKey.
        let spk = tx_out.script_pubkey.clone();
        let tx = signer.psbt.unsigned_tx();
        let mut cache = SighashCache::new(&tx);
        let sighash = cache
            .taproot_key_spend_signature_hash(0, &Prevouts::All(&[tx_out]), TapSighashType::Default)
            .unwrap();
        let output_key = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34]).unwrap();
        secp.verify_schnorr(signature, &Message::from(sighash), &output_key)
            .expect("key-path signature verifies against the tweaked output key");
    }

    #[test]
    fn verify_rejects_mismatching_taproot_internal_key() {
        // The declared internal key does not tweak to the output key committed to by the prevout's
        // scriptPubKey: the strict path rejects, the attested path trusts the caller.
        let secp = Secp256k1::verification_only();
        use bitcoin::secp256k1::SecretKey;
        let (other, _) = SecretKey::from_slice(&[9u8; 32])
            .unwrap()
            .x_only_public_key(&Secp256k1::signing_only());
        let script_pubkey = ScriptBuf::new_p2tr(&secp, other, None);
        let mut psbt = single_input_psbt();
        psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(1_000), script_pubkey });
        psbt.inputs[0].tap_internal_key = Some(XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap());

        assert_eq!(
            SignableInput::new(&psbt.clone().try_resolve().unwrap(), 0),
            Err(SignError::TaprootInternalKeyMismatch)
        );
        assert_eq!(
            SignableInput::new(&psbt.try_resolve().unwrap(), 0),
            Err(SignError::TaprootInternalKeyMismatch)
        );
    }

    #[test]
    fn signing_skips_existing_taproot_signatures() {
        let secp = Secp256k1::new();

        // Signing an input that already carries a key-path signature returns NotSigned:
        // the signer should not include already-signed inputs in the signing set.
        let (psbt, key_map) = tr_psbt();
        let existing = bitcoin::secp256k1::schnorr::Signature::from_slice(&[1u8; 64]).unwrap();
        let mut psbt = psbt;
        psbt.inputs[0].tap_key_sig =
            Some(taproot::Signature { signature: existing, sighash_type: TapSighashType::Default });
        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let result = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp);
        assert!(matches!(result, Err(SignError::NotSigned { .. })));
        // The original signature is preserved.
        let psbt = signer.psbt();
        assert_eq!(psbt.inputs[0].tap_key_sig.unwrap().signature, existing);

        // Similarly, a fully signed script-path input returns NotSigned.
        let (mut psbt, key_map) = tr_psbt();
        let xonly = psbt.inputs[0].tap_internal_key.unwrap();
        let leaf_hash = TapLeafHash::from_byte_array([1u8; 32]);
        psbt.inputs[0].tap_key_origins.insert(xonly, (vec![leaf_hash], KeySource::default()));
        psbt.inputs[0].tap_script_sigs.insert(
            (xonly, leaf_hash),
            taproot::Signature { signature: existing, sighash_type: TapSighashType::Default },
        );
        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let result = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp);
        assert!(matches!(result, Err(SignError::NotSigned { .. })));
    }

    /// A provider key whose public key does not match the ECDSA derivation entry's key must
    /// not produce a signature: the entry is skipped, not signed under the resolved key.
    #[test]
    fn signing_skips_key_not_matching_the_entrys_pubkey() {
        use bitcoin::key::PrivateKey;
        use bitcoin::secp256k1::SecretKey;
        use bitcoin::Network;

        let secp = Secp256k1::new();
        let (psbt, mut key_map) = keyed_psbt();
        // The provider resolves the entry's public key to the wrong secret key.
        let wrong = PrivateKey::new(SecretKey::from_slice(&[2u8; 32]).unwrap(), Network::Bitcoin);
        let pubkey = *key_map.keys().next().unwrap();
        key_map.insert(pubkey, wrong);

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let result = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp);
        assert!(matches!(result, Err(SignError::NotSigned { .. })));
    }

    /// A derivation entry pairing an unrelated public key with a key source the signer can
    /// resolve (fingerprint and path of its own wallet) must be skipped, so a forged entry
    /// cannot be used to obtain a signature under the resolved key.
    #[test]
    fn signing_skips_bip32_entry_not_deriving_to_the_entrys_pubkey() {
        use bitcoin::bip32::{DerivationPath, Xpriv};
        use bitcoin::key::PrivateKey;
        use bitcoin::secp256k1::SecretKey;
        use bitcoin::Network;

        let secp = Secp256k1::new();
        let xpriv = Xpriv::new_master(Network::Bitcoin, &[0x44; 16]).unwrap();
        let path = "m/0".parse::<DerivationPath>().unwrap();
        let foreign = PrivateKey::new(SecretKey::from_slice(&[2u8; 32]).unwrap(), Network::Bitcoin);

        let mut psbt = keyed_psbt().0;
        psbt.inputs[0].bip32_derivations.clear();
        psbt.inputs[0]
            .bip32_derivations
            .insert(foreign.public_key(&secp), (xpriv.fingerprint(&secp), path));

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let result = signer.signing_set_unchecked([0]).unwrap().sign(&xpriv, &secp);
        assert!(matches!(result, Err(SignError::NotSigned { .. })));
    }

    /// A provider key whose x-only public key does not match the taproot key-path entry's
    /// key must not produce a key-path signature.
    #[test]
    fn taproot_signing_skips_key_not_matching_the_entrys_pubkey() {
        use bitcoin::key::PrivateKey;
        use bitcoin::secp256k1::SecretKey;
        use bitcoin::Network;

        let secp = Secp256k1::new();
        let (psbt, mut key_map) = tr_psbt();
        let wrong = PrivateKey::new(SecretKey::from_slice(&[2u8; 32]).unwrap(), Network::Bitcoin);
        let pubkey = *key_map.keys().next().unwrap();
        key_map.insert(pubkey, wrong);

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let result = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp);
        assert!(matches!(result, Err(SignError::NotSigned { .. })));
    }

    /// A provider key whose x-only public key does not match the taproot script-path entry's
    /// key must not produce script-path signatures.
    #[test]
    fn taproot_script_signing_skips_key_not_matching_the_entrys_pubkey() {
        use bitcoin::key::PrivateKey;
        use bitcoin::secp256k1::SecretKey;
        use bitcoin::Network;

        let secp = Secp256k1::new();
        let (mut psbt, mut key_map) = tr_psbt();
        // Turn the key-path entry into a script-path entry for one leaf.
        let xonly = psbt.inputs[0].tap_internal_key.unwrap();
        let leaf_hash = TapLeafHash::from_byte_array([1u8; 32]);
        psbt.inputs[0].tap_key_origins.insert(xonly, (vec![leaf_hash], KeySource::default()));
        let wrong = PrivateKey::new(SecretKey::from_slice(&[2u8; 32]).unwrap(), Network::Bitcoin);
        let pubkey = *key_map.keys().next().unwrap();
        key_map.insert(pubkey, wrong);

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let result = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp);
        assert!(matches!(result, Err(SignError::NotSigned { .. })));
    }

    #[test]
    fn get_some_signs_a_subset_of_standalone_inputs() {
        let secp = Secp256k1::new();
        let (mut psbt, key_map) = keyed_psbt();
        // Duplicate the keyed input so the PSBT has two signable standalone inputs.
        psbt.inputs.push(psbt.inputs[0].clone());
        psbt.global.input_count = Count::from(2);

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let sigs = signer.signing_set([0, 1]).unwrap().sign(&key_map, &secp).unwrap();

        assert_eq!(sigs.len(), 2);
        assert_eq!(sigs.iter().map(|s| s.index).collect::<alloc::vec::Vec<_>>(), vec![0, 1]);
        assert!(sigs.iter().all(|s| s.len() == 1));
    }

    #[test]
    fn sign_input_produces_partial_sig() {
        let secp = Secp256k1::new();
        let (psbt, key_map) = keyed_psbt();
        let pubkey = *key_map.keys().next().unwrap();

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let sigs = signer.signing_set([0]).unwrap().sign(&key_map, &secp).unwrap();
        assert!(!sigs[0].is_empty());
        if let TypedSigs::Ecdsa(signatures) = &sigs[0].signatures {
            let used: Vec<PublicKey> = signatures.iter().map(|(pk, _)| *pk).collect();
            let psbt = signer.apply(sigs).expect("fresh signable input signatures").psbt();
            assert_eq!(used, vec![pubkey]);
            assert_eq!(psbt.inputs[0].partial_sigs.len(), 1);
        } else {
            panic!("no ECDSA signatures were generated")
        }
    }

    #[test]
    fn bindable_sign_input_signs_the_bound_input() {
        let secp = Secp256k1::new();
        let (psbt, key_map) = keyed_psbt();

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let sigs = signer.signing_set([0]).unwrap().sign(&key_map, &secp).unwrap();
        assert_eq!(sigs[0].index, 0);
        assert_eq!(sigs.len(), 1);
        let psbt = signer.apply(sigs).unwrap().psbt();
        assert_eq!(psbt.inputs[0].partial_sigs.len(), 1);
    }

    #[test]
    fn bindable_sign_all_signs_every_input() {
        let secp = Secp256k1::new();
        let (psbt, key_map) = keyed_psbt();

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp).unwrap();
        assert_eq!(sigs.len(), 1);
        let psbt = signer.apply(sigs).unwrap().psbt();
        assert_eq!(psbt.inputs[0].partial_sigs.len(), 1);
    }

    #[test]
    fn sign_input_is_strict_while_sign_input_unchecked_signs_witness_only() {
        let secp = Secp256k1::new();
        let (mut psbt, key_map) = keyed_psbt();
        witness_only(&mut psbt);

        // Strict: a witness-only non-P2TR input cannot be verified.
        let signer = Signer::new(psbt.clone().try_resolve().unwrap()).unwrap();
        assert_eq!(
            signer.signing_set([0]).unwrap_err(),
            SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo)
        );

        // Unchecked: the caller attests the funding data out-of-band.
        let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp).unwrap();
        assert_eq!(sigs.len(), 1);
        let psbt = signer.apply(sigs).unwrap().psbt();
        assert_eq!(psbt.inputs[0].partial_sigs.len(), 1);
    }

    #[test]
    fn bindable_sign_all_unchecked_signs_witness_only() {
        let secp = Secp256k1::new();
        let (mut psbt, key_map) = keyed_psbt();
        witness_only(&mut psbt);

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&key_map, &secp).unwrap();
        assert_eq!(sigs.len(), 1);
    }

    #[test]
    fn bindable_sign_input_reports_out_of_bounds() {
        let (psbt, _key_map) = keyed_psbt();

        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        assert_eq!(
            signer.signing_set([1]).unwrap_err(),
            SignError::IndexOutOfBounds(IndexOutOfBoundsError::Inputs { index: 1, length: 1 })
        );
    }

    #[test]
    fn apply_rejects_out_of_bounds_index_even_when_empty() {
        // An entry with no signatures is skipped only after its index is bounds-checked.
        let (psbt, _) = keyed_psbt();
        let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
        let empty = InputSigs { index: 1, signatures: TypedSigs::Ecdsa(vec![]) };
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        let err = signer.apply([empty]).expect_err("out-of-bounds index is rejected");
        assert_eq!(
            err,
            SignError::IndexOutOfBounds(IndexOutOfBoundsError::Inputs { index: 1, length: 1 })
        );
    }

    #[cfg(all(feature = "miniscript", feature = "rand", feature = "std"))]
    mod get_key {
        use std::format;
        use std::str::FromStr;

        use bitcoin::bip32::{ChildNumber, DerivationPath, IntoDerivationPath, Xpriv};
        use bitcoin::secp256k1::{Secp256k1, Signing};
        use bitcoin::PrivateKey;
        use miniscript::descriptor::{Descriptor, DescriptorSecretKey};

        use super::*;

        fn gen_keys() -> (PrivateKey, PublicKey, Secp256k1<bitcoin::secp256k1::All>) {
            use bitcoin::secp256k1::{rand, SecretKey};
            use bitcoin::Network;

            let secp = Secp256k1::new();
            let sk = SecretKey::new(&mut rand::thread_rng());
            let priv_key = PrivateKey::new(sk, Network::Testnet4);
            let pk = PublicKey::from_private_key(&secp, &priv_key);

            (priv_key, pk, secp)
        }

        #[test]
        fn pubkey_map_get_key_negates_odd_parity_keys() {
            let (mut priv_key, mut pk, secp) = gen_keys();
            let (xonly, parity) = pk.inner.x_only_public_key();

            let mut pubkey_map: HashMap<PublicKey, PrivateKey> = HashMap::new();

            if parity == bitcoin::secp256k1::Parity::Even {
                priv_key = PrivateKey {
                    compressed: priv_key.compressed,
                    network: priv_key.network,
                    inner: priv_key.inner.negate(),
                };
                pk = priv_key.public_key(&secp);
            }

            pubkey_map.insert(pk, priv_key);

            let req_result = pubkey_map.get_key(&KeyRequest::XOnlyPubkey(xonly), &secp).unwrap();

            let retrieved_key = req_result.unwrap();

            let retrieved_pub_key = retrieved_key.public_key(&secp);
            let (retrieved_xonly, retrieved_parity) = retrieved_pub_key.inner.x_only_public_key();

            assert_eq!(xonly, retrieved_xonly);
            assert_eq!(
                retrieved_parity,
                bitcoin::secp256k1::Parity::Even,
                "Key should be normalized to have even parity, even when original had odd parity"
            );
        }

        #[test]
        fn xpriv_bip32_request_succeeds() {
            use bitcoin::bip32::DerivationPath;
            use bitcoin::Network;
            use miniscript::hex::hex;
            let secp = Secp256k1::new();

            let seed = hex!("000102030405060708090a0b0c0d0e0f");
            let parent_xpriv: Xpriv = Xpriv::new_master(Network::Bitcoin, &seed).unwrap();
            let path: DerivationPath = "m/1/2/3".parse().unwrap();
            let path_prefix: DerivationPath = "m/1".parse().unwrap();

            let expected_private_key = parent_xpriv.derive_priv(&secp, &path).unwrap().to_priv();

            let derived_xpriv = parent_xpriv.derive_priv(&secp, &path_prefix).unwrap();

            let derived_key = derived_xpriv
                .get_key(&KeyRequest::Bip32((parent_xpriv.fingerprint(&secp), path)), &secp)
                .unwrap();

            assert_eq!(derived_key, Some(expected_private_key));
        }

        #[test]
        fn xpriv_bip32_request_wrong_first_segment() {
            use bitcoin::bip32::DerivationPath;
            use bitcoin::Network;
            use miniscript::hex::hex;
            let secp = Secp256k1::new();

            let seed = hex!("000102030405060708090a0b0c0d0e0f");
            let parent_xpriv: Xpriv = Xpriv::new_master(Network::Bitcoin, &seed).unwrap();
            let path: DerivationPath = "m/2/3".parse().unwrap();
            let path_prefix: DerivationPath = "m/1".parse().unwrap();

            let derived_xpriv = parent_xpriv.derive_priv(&secp, &path_prefix).unwrap();

            let derived_key = derived_xpriv
                .get_key(&KeyRequest::Bip32((parent_xpriv.fingerprint(&secp), path)), &secp)
                .unwrap();

            // Fingerprint matches but first path segment (2) != child_number (1).
            assert_eq!(derived_key, None);
        }

        #[test]
        fn xpriv_bip32_request_fp_mismatch() {
            use bitcoin::bip32::DerivationPath;
            use bitcoin::Network;
            use miniscript::hex::hex;
            let secp = Secp256k1::new();

            let seed = hex!("000102030405060708090a0b0c0d0e0f");
            let other_seed = hex!("aabbccddeeff00112233445566778899");
            let parent_xpriv: Xpriv = Xpriv::new_master(Network::Bitcoin, &seed).unwrap();
            let other_xpriv: Xpriv = Xpriv::new_master(Network::Bitcoin, &other_seed).unwrap();
            let path: DerivationPath = "m/1".parse().unwrap();

            let derived_xpriv = parent_xpriv.derive_priv(&secp, &path).unwrap();

            let derived_key = derived_xpriv
                .get_key(&KeyRequest::Bip32((other_xpriv.fingerprint(&secp), path)), &secp)
                .unwrap();

            // Fingerprint mismatch but path nonempty and first segment matches child_number.
            assert_eq!(derived_key, None);
        }

        #[test]
        fn get_key_xpriv_with_key_origin_and_derivation_path() {
            use alloc::format;

            use bitcoin::bip32::DerivationPath;
            use bitcoin::Network;
            use miniscript::descriptor::DescriptorSecretKey;
            use miniscript::hex::hex;

            let secp = Secp256k1::new();

            let seed = hex!("000102030405060708090a0b0c0d0e0f");
            let master_xprv: Xpriv = Xpriv::new_master(Network::Bitcoin, &seed).unwrap();
            let fingerprint = master_xprv.fingerprint(&secp);

            // An account-level xprv with origin info and a wildcard: the xprv is anchored
            // at `m/84'/0'` while the request path is master-relative.
            let account_xprv = master_xprv
                .derive_priv(&secp, &"m/84'/0'".parse::<DerivationPath>().unwrap())
                .unwrap();
            let descriptor_sk = format!("[{}/84'/0']{}/0/*", fingerprint, account_xprv)
                .parse::<DescriptorSecretKey>()
                .unwrap();

            let request_path: DerivationPath = "m/84'/0'/0/5".parse().unwrap();

            let expected = master_xprv.derive_priv(&secp, &request_path).unwrap().to_priv();

            let key_request = KeyRequest::Bip32((fingerprint, request_path));

            assert_eq!(descriptor_sk.get_key(&key_request, &secp).unwrap(), Some(expected));
        }

        #[test]
        fn get_key_xpriv_rejects_sibling_path() {
            use alloc::format;

            use bitcoin::bip32::DerivationPath;
            use bitcoin::Network;
            use miniscript::descriptor::DescriptorSecretKey;
            use miniscript::hex::hex;

            let secp = Secp256k1::new();

            let seed = hex!("000102030405060708090a0b0c0d0e0f");
            let master_xprv: Xpriv = Xpriv::new_master(Network::Bitcoin, &seed).unwrap();

            let descriptor_sk =
                format!("{}/0/*", master_xprv).parse::<DescriptorSecretKey>().unwrap();

            // The request fingerprint matches the xprv itself, but `m/9/7` is a sibling of
            // the descriptor's `0/*` branch.
            let request_path: DerivationPath = "m/9/7".parse().unwrap();
            let key_request = KeyRequest::Bip32((master_xprv.fingerprint(&secp), request_path));

            assert_eq!(descriptor_sk.get_key(&key_request, &secp).unwrap(), None);
        }

        #[test]
        fn get_key_xpriv_checks_wildcard_step() {
            use alloc::format;

            use bitcoin::bip32::DerivationPath;
            use miniscript::descriptor::DescriptorSecretKey;

            /// Expected outcome of a test case.
            #[derive(Debug)]
            enum Exp {
                /// Expect the key derived at this path relative to the master key.
                Key(&'static str),
                /// Expect `Ok(None)`: the request path does not match the descriptor key.
                NoMatch,
                /// Expect `Err(GetKeyError::NotSupported)`.
                NotSupported,
            }

            struct TestCase {
                name: &'static str,
                /// Appended to the master_xprv.
                key_suffix: &'static str,
                /// Relative to the master key.
                request_path: &'static str,
                exp: Exp,
            }

            let cases = [
                TestCase {
                    name: "unhardened wildcard, unhardened step",
                    key_suffix: "/0/*",
                    request_path: "0/1",
                    exp: Exp::Key("0/1"),
                },
                TestCase {
                    name: "unhardened wildcard, hardened step",
                    key_suffix: "/0/*",
                    request_path: "0/1h",
                    exp: Exp::NotSupported,
                },
                TestCase {
                    name: "hardened wildcard, unhardened step",
                    key_suffix: "/0/*h",
                    request_path: "0/1",
                    exp: Exp::NotSupported,
                },
                TestCase {
                    name: "hardened wildcard, hardened step",
                    key_suffix: "/0/*h",
                    request_path: "0/1h",
                    exp: Exp::Key("0/1h"),
                },
                TestCase {
                    name: "wildcard, empty request path",
                    key_suffix: "/*",
                    request_path: "",
                    exp: Exp::NotSupported,
                },
                TestCase {
                    name: "multipath wildcard, hardened step",
                    key_suffix: "/<0;1>/*",
                    request_path: "0/1h",
                    exp: Exp::NotSupported,
                },
                TestCase {
                    name: "no wildcard, request path longer than key path",
                    key_suffix: "",
                    request_path: "9/7",
                    exp: Exp::NoMatch,
                },
                TestCase {
                    name: "wildcard, request path longer than key path plus one step",
                    key_suffix: "/0/*",
                    request_path: "0/1/2",
                    exp: Exp::NoMatch,
                },
            ];

            let secp = Secp256k1::new();
            let master_xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
                .parse::<Xpriv>()
                .unwrap();
            let fingerprint = master_xprv.fingerprint(&secp);

            for test_case in &cases {
                let descriptor_sk = format!("{}{}", master_xprv, test_case.key_suffix)
                    .parse::<DescriptorSecretKey>()
                    .unwrap();

                let key_request = KeyRequest::Bip32((
                    fingerprint,
                    test_case.request_path.parse::<DerivationPath>().unwrap(),
                ));

                match (&test_case.exp, descriptor_sk.get_key(&key_request, &secp)) {
                    (Exp::Key(path), Ok(Some(key))) => {
                        let exp = master_xprv
                            .derive_priv(&secp, &path.parse::<DerivationPath>().unwrap())
                            .unwrap()
                            .to_priv();
                        assert_eq!(key, exp, "{}", test_case.name);
                    }
                    (Exp::NoMatch, Ok(None)) => {}
                    (Exp::NotSupported, Err(GetKeyError::NotSupported)) => {}
                    (exp, got) => panic!("{}: expected {:?}, got {:?}", test_case.name, exp, got),
                }
            }
        }

        /// GetKey on a `KeyMap` built from `descriptor`, returning the private key for `request`.
        fn keymap_get_key<C: Signing>(
            descriptor: &str,
            request: &KeyRequest,
            secp: &Secp256k1<C>,
        ) -> Result<Option<PrivateKey>, crate::GetKeyError> {
            let (_, keymap) = Descriptor::parse_descriptor(secp, descriptor).unwrap();
            keymap.get_key(request, secp)
        }

        #[test]
        fn get_key_single_key() {
            let secp = Secp256k1::new();

            let descriptor_sk_s =
                "[90b6a706/44'/0'/0'/0/0]cMk8gWmj1KpjdYnAWwsEDekodMYhbyYBhG8gMtCCxucJ98JzcNij";

            let single = match descriptor_sk_s.parse::<DescriptorSecretKey>().unwrap() {
                DescriptorSecretKey::Single(single) => single,
                _ => panic!("unexpected DescriptorSecretKey variant"),
            };

            let want_sk = single.key;
            let descriptor_s = format!("wpkh({})", descriptor_sk_s);

            let pk = want_sk.public_key(&secp);
            let request = KeyRequest::Pubkey(pk);
            let got_sk = keymap_get_key(&descriptor_s, &request, &secp)
                .expect("get_key call errored")
                .expect("failed to find the key");
            assert_eq!(got_sk, want_sk)
        }

        #[test]
        fn get_key_xpriv_child_depth_one() {
            let secp = Secp256k1::new();

            let s = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
            let master = s.parse::<Xpriv>().unwrap();

            let child_number = ChildNumber::from_hardened_idx(44).unwrap();
            let child = master.derive_priv(&secp, &[child_number]).unwrap();

            let want_sk = child.to_priv();
            let descriptor_s = format!("wpkh({}/44')", s);

            let pk = want_sk.public_key(&secp);
            let request = KeyRequest::Pubkey(pk);
            let got_sk = keymap_get_key(&descriptor_s, &request, &secp)
                .expect("get_key call errored")
                .expect("failed to find the key");
            assert_eq!(got_sk, want_sk)
        }

        #[test]
        fn get_key_xpriv_with_path() {
            let secp = Secp256k1::new();

            let s = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
            let master = s.parse::<Xpriv>().unwrap();

            let first_external_child = "44'/0'/0'/0/0";
            let derivation_path = first_external_child.into_derivation_path().unwrap();
            let child = master.derive_priv(&secp, &derivation_path).unwrap();

            let want_sk = child.to_priv();
            let descriptor_s = format!("wpkh({}/44'/0'/0'/0/*)", s);

            let key_source = (master.fingerprint(&secp), derivation_path);
            let request = KeyRequest::Bip32(key_source);
            let got_sk = keymap_get_key(&descriptor_s, &request, &secp)
                .expect("get_key call errored")
                .expect("failed to find the key");

            assert_eq!(got_sk, want_sk)
        }

        #[test]
        fn get_key_xpriv_with_key_origin() {
            let secp = Secp256k1::new();

            let descriptor_str = "wpkh([d34db33f/84h/1h/0h]tprv8ZgxMBicQKsPd3EupYiPRhaMooHKUHJxNsTfYuScep13go8QFfHdtkG9nRkFGb7busX4isf6X9dURGCoKgitaApQ6MupRhZMcELAxTBRJgS/*)";
            let descriptor_sk = DescriptorSecretKey::from_str("[d34db33f/84h/1h/0h]tprv8ZgxMBicQKsPd3EupYiPRhaMooHKUHJxNsTfYuScep13go8QFfHdtkG9nRkFGb7busX4isf6X9dURGCoKgitaApQ6MupRhZMcELAxTBRJgS/*").unwrap();
            let xpriv = match descriptor_sk {
                DescriptorSecretKey::XPrv(descriptor_xkey) => descriptor_xkey,
                _ => unreachable!(),
            };

            let expected_deriv_path: DerivationPath =
                (&[ChildNumber::Normal { index: 0 }][..]).into();
            let expected_pk =
                xpriv.xkey.derive_priv(&secp, &expected_deriv_path).unwrap().to_priv();

            let derivation_path = DerivationPath::from_str("84'/1'/0'/0").unwrap();
            let (fp, _) = xpriv.origin.unwrap();
            let request = KeyRequest::Bip32((fp, derivation_path));

            let pk = keymap_get_key(descriptor_str, &request, &secp)
                .expect("get_key should not fail")
                .expect("get_key should return a `PrivateKey`");

            assert_eq!(pk, expected_pk);
        }

        #[test]
        fn get_key_keymap_no_match() {
            let secp = Secp256k1::new();

            // Create a keymap with one key.
            let descriptor_s = "wpkh(cMk8gWmj1KpjdYnAWwsEDekodMYhbyYBhG8gMtCCxucJ98JzcNij)";

            // Request a different public key that doesn't exist in the keymap.
            let different_sk =
                PrivateKey::from_str("cNJFgo1driFnPcBdBX8BrJrpxchBWXwXCvNH5SoSkdcF6JXXwHMm")
                    .unwrap();
            let different_pk = different_sk.public_key(&secp);
            let request = KeyRequest::Pubkey(different_pk);

            let result = keymap_get_key(descriptor_s, &request, &secp).unwrap();
            assert!(result.is_none(), "Should return None when no matching key is found");
        }

        #[test]
        fn get_key_descriptor_secret_key_xonly_not_supported() {
            let secp = Secp256k1::new();

            let descriptor_sk = DescriptorSecretKey::from_str("xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi").unwrap();

            // Create an x-only public key request.
            let sk = PrivateKey::from_str("cMk8gWmj1KpjdYnAWwsEDekodMYhbyYBhG8gMtCCxucJ98JzcNij")
                .unwrap();
            let xonly_pk = sk.public_key(&secp).inner.x_only_public_key().0;
            let request = KeyRequest::XOnlyPubkey(xonly_pk);

            let result = descriptor_sk.get_key(&request, &secp);
            assert!(matches!(result, Err(crate::GetKeyError::NotSupported)));

            // Also test with a KeyMap.
            let descriptor_s = "wpkh(xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi)";
            // While requesting an x-only key from an individual xprv, that's an error. But from a
            // keymap, which might have both x-only keys and regular xprvs, we treat errors as
            // "key not found".
            let result = keymap_get_key(descriptor_s, &request, &secp);
            assert!(matches!(result, Ok(None)));
        }

        #[test]
        fn get_key_descriptor_secret_key_xonly_multipath() {
            let secp = Secp256k1::new();

            let descriptor_sk = DescriptorSecretKey::from_str("[d34db33f/84h/0h/0h]tprv8ZgxMBicQKsPd3EupYiPRhaMooHKUHJxNsTfYuScep13go8QFfHdtkG9nRkFGb7busX4isf6X9dURGCoKgitaApQ6MupRhZMcELAxTBRJgS/<0;1>").unwrap();

            // Request with a different fingerprint.
            let different_fingerprint = bitcoin::bip32::Fingerprint::from([0x12, 0x34, 0x56, 0x78]);
            let path = DerivationPath::from_str("84'/1'/0'/0").unwrap();
            let request = KeyRequest::Bip32((different_fingerprint, path));

            let result = descriptor_sk.get_key(&request, &secp).unwrap();
            assert!(result.is_none(), "Should return None when fingerprint doesn't match");

            // Create an x-only public key request -- now we get "not supported".
            let sk = PrivateKey::from_str("cMk8gWmj1KpjdYnAWwsEDekodMYhbyYBhG8gMtCCxucJ98JzcNij")
                .unwrap();
            let xonly_pk = sk.public_key(&secp).inner.x_only_public_key().0;
            let request_x = KeyRequest::XOnlyPubkey(xonly_pk);

            let result = descriptor_sk.get_key(&request_x, &secp);
            assert!(matches!(result, Err(crate::GetKeyError::NotSupported)));

            // Also test with a KeyMap; as in the previous test, the error turns to None.
            let descriptor_s = "wpkh([d34db33f/84h/1h/0h]tprv8ZgxMBicQKsPd3EupYiPRhaMooHKUHJxNsTfYuScep13go8QFfHdtkG9nRkFGb7busX4isf6X9dURGCoKgitaApQ6MupRhZMcELAxTBRJgS/<0;1>/*)";
            let result = keymap_get_key(descriptor_s, &request, &secp).unwrap();
            assert!(result.is_none(), "Should return None when fingerprint doesn't match");
            let result = keymap_get_key(descriptor_s, &request_x, &secp).unwrap();
            assert!(result.is_none(), "Should return None even on error");
        }
    }
}
