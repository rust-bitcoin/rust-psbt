// SPDX-License-Identifier: CC0-1.0

//! Integration tests for the BIP-370 Finalizer role: assembling final script sigs and witnesses
//! from signed inputs, across the taproot key-spend and script-spend paths.

#![cfg(all(feature = "std", feature = "miniscript"))]

use std::collections::BTreeMap;

use bitcoin::{opcodes, EcdsaSighashType, TapSighashType};
use psbt_v2::bitcoin::absolute::LockTime;
use psbt_v2::bitcoin::bip32::KeySource;
use psbt_v2::bitcoin::key::{Keypair, TapTweak};
use psbt_v2::bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGADD, OP_NUMEQUAL};
use psbt_v2::bitcoin::script::Builder;
use psbt_v2::bitcoin::secp256k1::{Message, Secp256k1, SecretKey, XOnlyPublicKey};
use psbt_v2::bitcoin::sighash::{Prevouts, SighashCache};
use psbt_v2::bitcoin::taproot::{LeafVersion, Signature as TapSignature, TaprootBuilder};
use psbt_v2::bitcoin::transaction::Version;
use psbt_v2::bitcoin::{
    Amount, Network, OutPoint, PrivateKey, PublicKey, ScriptBuf, Transaction, TxIn, TxOut, Witness,
};
use psbt_v2::{Creator, FinalizableInput, FinalizeError, Finalizer, Input, Output, Psbt, Signer};

/// Deterministic per-user key material: the key map handed to a signing session together with
/// the user's public key.
fn user(seed: u8) -> (BTreeMap<PublicKey, PrivateKey>, PublicKey) {
    let secp = Secp256k1::new();
    let secret_key = PrivateKey::new(SecretKey::from_slice(&[seed; 32]).unwrap(), Network::Bitcoin);
    let public_key = secret_key.public_key(&secp);
    (BTreeMap::from([(public_key, secret_key)]), public_key)
}

/// Builds the deterministic funding transaction paying `tx_out` at `vout`
fn funding_tx(vout: usize, tx_out: TxOut) -> Transaction {
    let mut output = vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new() }; vout];
    output.push(tx_out);
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output,
    }
}

/// A witness-only P2TR key-path input worth 1,000 sats whose internal key is `public_key`'s,
/// recorded in `tap_key_origins`.
fn tr_input(public_key: PublicKey) -> Input {
    let secp = Secp256k1::verification_only();
    let xonly = public_key.inner.x_only_public_key().0;
    let tx_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2tr(&secp, xonly, None),
    };
    let funding_tx = funding_tx(0, tx_out.clone());
    let mut input = Input::new(&OutPoint { txid: funding_tx.compute_txid(), vout: 0 });
    input.witness_utxo = Some(tx_out);
    input.tap_internal_key = Some(xonly);
    input.tap_key_origins.insert(xonly, (vec![], KeySource::default()));
    input
}

/// A funded P2WPKH input worth 1,000 sats whose key is recorded in `bip32_derivations`.
fn wpkh_input(public_key: PublicKey, vout: usize) -> Input {
    let tx_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash().unwrap()),
    };
    let funding_tx = funding_tx(vout, tx_out.clone());
    let mut input = Input::new(&OutPoint { txid: funding_tx.compute_txid(), vout: vout as u32 });
    input.witness_utxo = Some(tx_out);
    input.non_witness_utxo = Some(funding_tx);
    input.bip32_derivations.insert(public_key, KeySource::default());
    input
}

/// A funded P2WSH input worth 1,000 sats paying a `pk()` script for `public_key`.
fn wsh_input(public_key: PublicKey) -> Input {
    let witness_script =
        Builder::new().push_key(&public_key).push_opcode(OP_CHECKSIG).into_script();
    let tx_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2wsh(&witness_script.wscript_hash()),
    };
    let funding_tx = funding_tx(0, tx_out.clone());
    let mut input = Input::new(&OutPoint { txid: funding_tx.compute_txid(), vout: 0 });
    input.witness_utxo = Some(tx_out);
    input.non_witness_utxo = Some(funding_tx);
    input.witness_script = Some(witness_script);
    input.bip32_derivations.insert(public_key, KeySource::default());
    input
}

/// Assembles `inputs` into a one-output PSBT via the Creator role
fn unsigned_psbt(inputs: Vec<Input>) -> Psbt {
    let mut constructor = Creator::new().constructor_modifiable();
    for input in inputs {
        constructor = constructor.input(input).expect("lock time must be determinable");
    }
    constructor
        .output(Output::new(TxOut {
            value: Amount::from_sat(900),
            script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
        }))
        .expect("test fixture output is valid")
        .psbt()
}

// A signed taproot key-path input finalizes to a single-element witness: just the key-spend
// signature.
#[test]
fn finalize_taproot_key_spend() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let psbt = unsigned_psbt(vec![tr_input(public_key)]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let psbt = signer.apply(sigs).unwrap().psbt();
    assert!(psbt.inputs[0].tap_key_sig.is_some());

    let finalized = Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap();
    assert_eq!(finalized.inputs[0].final_script_witness.as_ref().unwrap().len(), 1);
}

// BIP-371 makes PSBT_IN_TAP_INTERNAL_KEY optional: a key-spend input that only carries the
// signature (produced off-band by a tweaked-key signer) finalizes to the key-spend witness.
#[test]
fn finalize_taproot_key_spend_without_internal_key() {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[3u8; 32]).unwrap());
    let (xonly, _) = keypair.x_only_public_key();

    let tx_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2tr(&secp, xonly, None),
    };
    let funding = funding_tx(0, tx_out.clone());
    let mut input = Input::new(&OutPoint { txid: funding.compute_txid(), vout: 0 });
    input.witness_utxo = Some(tx_out.clone());
    // No tap_internal_key, no tap_key_origins: only the signature identifies the key spend.

    let mut psbt = unsigned_psbt(vec![input]);

    // Sign the key-spend sighash with the tweaked keypair, as a tweaked-key signer would.
    let tx = psbt.clone().try_resolve().unwrap().unsigned_tx();
    let sighash = SighashCache::new(&tx)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&[&tx_out]), TapSighashType::Default)
        .unwrap();
    let tweaked = keypair.tap_tweak(&secp, None);
    let signature = secp.sign_schnorr_no_aux_rand(&Message::from(sighash), &tweaked.to_keypair());
    psbt.inputs[0].tap_key_sig =
        Some(TapSignature { signature, sighash_type: TapSighashType::Default });

    let finalized = Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap();
    let witness = finalized.inputs[0].final_script_witness.as_ref().unwrap();
    assert_eq!(witness.len(), 1);
}

// Two users sign a single taproot script-path input (a 2-of-2 tapscript multisig leaf): the
// fully-signed input finalizes through the taproot script spend.
#[test]
fn finalize_taproot_script_path() {
    let secp = Secp256k1::new();
    let (a_keys, a_public_key) = user(1);
    let (b_keys, b_public_key) = user(2);
    let a_xonly = a_public_key.inner.x_only_public_key().0;
    let b_xonly = b_public_key.inner.x_only_public_key().0;

    let leaf_script = Builder::new()
        .push_x_only_key(&a_xonly)
        .push_opcode(OP_CHECKSIG)
        .push_x_only_key(&b_xonly)
        .push_opcode(OP_CHECKSIGADD)
        .push_int(2)
        .push_opcode(OP_NUMEQUAL)
        .into_script();
    // The internal key is held by nobody: only script-path signatures are possible.
    let internal_key = XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap();
    let spend_info = TaprootBuilder::new()
        .add_leaf(0, leaf_script.clone())
        .unwrap()
        .finalize(&secp, internal_key)
        .unwrap();
    let tx_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
    };
    let funding_tx = funding_tx(0, tx_out.clone());
    let mut input = Input::new(&OutPoint { txid: funding_tx.compute_txid(), vout: 0 });
    input.witness_utxo = Some(tx_out);
    input.non_witness_utxo = Some(funding_tx);
    input.tap_internal_key = Some(internal_key);
    input.tap_merkle_root = spend_info.merkle_root();
    let leaf_hash = leaf_script.tapscript_leaf_hash();
    input.tap_key_origins.insert(a_xonly, (vec![leaf_hash], KeySource::default()));
    input.tap_key_origins.insert(b_xonly, (vec![leaf_hash], KeySource::default()));
    let control_block = spend_info
        .control_block(&(leaf_script.clone(), LeafVersion::TapScript))
        .expect("leaf was added to the tree");
    input.tap_scripts.insert(control_block, (leaf_script, LeafVersion::TapScript));

    let psbt = unsigned_psbt(vec![input]);

    // User A signs, then user B signs the same leaf on top of it.
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&a_keys, &secp).unwrap();
    let signer = signer.apply(sigs).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&b_keys, &secp).unwrap();
    let psbt = signer.apply(sigs).unwrap().psbt();
    assert_eq!(psbt.inputs[0].tap_script_sigs.len(), 2);

    // The fully-signed script-path input finalizes through the taproot script spend.
    let finalized =
        Finalizer::new(psbt.clone().try_resolve().unwrap()).unwrap().finalize(&secp).unwrap();
    // Witness: [sig_a, sig_b, leaf_script, control_block].
    assert_eq!(finalized.inputs[0].final_script_witness.as_ref().unwrap().len(), 4);

    // The malleable single-input path finalizes the same script spend.
    let finalizer = Finalizer::new(psbt.try_resolve().unwrap()).unwrap();
    let input = finalizer.finalizable_input(0).unwrap().malleable(true).finalize().unwrap();
    assert_eq!(input.final_script_witness.as_ref().unwrap().len(), 4);
}

// Unselected, unfinalized inputs pass through `finalize_inputs` unchanged and unchecked: they
// carry no final scripts yet.
#[test]
fn finalize_inputs_passes_unselected_inputs_through_unchecked() {
    let secp = Secp256k1::new();
    let (a_keys, a_public_key) = user(1);

    let psbt = unsigned_psbt(vec![tr_input(a_public_key), wpkh_input(a_public_key, 1)]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&a_keys, &secp).unwrap();
    let psbt = signer.apply(sigs).unwrap().psbt();

    let finalizer = Finalizer::new(psbt.try_resolve().unwrap()).unwrap();
    let finalized = finalizer.finalize_inputs(vec![finalizer.finalizable_input(0).unwrap()], &secp);

    // Selecting only input 0 leaves input 1 unfinalized: it is passed through as-is.
    assert!(finalized.is_ok());

    assert!(finalized.as_ref().unwrap()[0].final_script_witness.is_some());
    assert!(finalized.unwrap()[1].final_script_witness.is_none());
}

// A downstream crate must be able to name `FinalizableInput` in its own signatures.
fn finalize_handle(handle: FinalizableInput<'_>) -> Result<Input, FinalizeError> {
    handle.finalize()
}

#[test]
fn finalizable_input_is_exported() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let psbt = unsigned_psbt(vec![tr_input(public_key)]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let psbt = signer.apply(sigs).unwrap().psbt();

    let finalizer = Finalizer::new(psbt.try_resolve().unwrap()).unwrap();
    let input = finalize_handle(finalizer.finalizable_input(0).unwrap()).unwrap();
    assert!(input.final_script_witness.is_some());
}

// An already-finalized input has no signing material left, so the strict constructor rejects it
// instead of handing out a handle that can only fail to re-satisfy.
#[test]
fn finalizable_input_rejects_finalized_input() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let psbt = unsigned_psbt(vec![tr_input(public_key)]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let psbt = signer.apply(sigs).unwrap().psbt();
    let psbt = Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap().psbt();

    let finalizer = Finalizer::new(psbt.try_resolve().unwrap()).unwrap();
    match finalizer.finalizable_input(0) {
        Err(FinalizeError::AlreadyFinalized { input_index }) => assert_eq!(input_index, 0),
        other => panic!("expected AlreadyFinalized, got {:?}", other),
    }
}

// A witness is only valid for the transaction it was produced for: finalizing a signed input
// against a PSBT whose outputs were changed after signing must fail the interpreter check.
#[test]
fn finalize_inputs_rejects_witness_invalid_for_the_transaction() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let psbt = unsigned_psbt(vec![tr_input(public_key)]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let mut psbt = signer.apply(sigs).unwrap().psbt();

    // SIGHASH_DEFAULT key-spend signatures commit to every output.
    psbt.outputs[0].amount = Amount::from_sat(800);

    let finalizer = Finalizer::new(psbt.try_resolve().unwrap()).unwrap();
    let error = finalizer
        .finalize_inputs(vec![finalizer.finalizable_input(0).unwrap()], &secp)
        .unwrap_err();
    assert!(matches!(
        error.as_slice(),
        [FinalizeError::InterpreterSatisfaction { input_index: 0, .. }]
    ));
}

// Re-finalizing validates already-finalized inputs: a tampered final witness is caught by the
// interpreter check when the PSBT is passed through `finalize` again.
#[test]
fn finalize_validates_already_finalized_inputs() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let psbt = unsigned_psbt(vec![tr_input(public_key)]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let signed = signer.apply(sigs).unwrap().psbt();

    let finalized = Finalizer::new(signed.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap();
    let mut psbt = finalized.psbt();

    // Tamper the final witness: it no longer satisfies the funding script.
    psbt.inputs[0].final_script_witness = Some(Witness::from_slice(&[vec![0x01; 64]]));

    let error = Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap_err();
    assert!(matches!(
        error.as_slice(),
        [FinalizeError::InterpreterSatisfaction { input_index: 0, .. }]
    ));
}

// finalize() canonicalizes already-finalized inputs: it keeps their final scripts but clears any
// dangling signing material that a blind combine may have merged back in.
#[test]
fn finalize_clears_dangling_fields_on_already_finalized_input() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let psbt = unsigned_psbt(vec![tr_input(public_key)]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let signed = signer.apply(sigs).unwrap().psbt();

    let finalized = Finalizer::new(signed.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap();
    let witness = finalized.inputs[0].final_script_witness.clone().unwrap();

    // A blind combine may merge signing material back onto the finalized input: here the
    // declaration the key-spend signature actually used, which finalization clears.
    let mut psbt = finalized.psbt();
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::from(TapSighashType::Default));

    let re_finalized =
        Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap();

    assert_eq!(re_finalized.inputs[0].final_script_witness, Some(witness));
    assert!(re_finalized.inputs[0].sighash_type.is_none());
}

/// Signs a P2WPKH input under the given ECDSA sighash type declaration and returns it as it looks
/// after finalization: final scripts set, signing material and declaration cleared.
fn finalized_wpkh_input(seed: u8, ty: bitcoin::EcdsaSighashType) -> Input {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(seed);

    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0)]);
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::from(ty));
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let signed = signer.apply(sigs).unwrap().psbt();

    let mut finalized = Finalizer::new(signed.try_resolve().unwrap())
        .unwrap()
        .finalize(&secp)
        .expect("a declared signature must finalize")
        .psbt();
    let finalized_input = finalized.inputs.remove(0);
    assert!(finalized_input.sighash_type.is_none(), "finalization clears the declaration");
    finalized_input
}

// An input finalized elsewhere (e.g. combined into this PSBT) may declare no sighash type.
// Finalization must not fail merely because the input declares nothing, as long as its
// embedded signature uses the default type (SIGHASH_ALL for ECDSA).
#[test]
fn finalize_accepts_finalized_input_without_declared_sighash_type() {
    let secp = Secp256k1::new();
    let psbt = unsigned_psbt(vec![finalized_wpkh_input(1, bitcoin::EcdsaSighashType::All)]);

    Finalizer::new(psbt.try_resolve().unwrap())
        .unwrap()
        .finalize(&secp)
        .expect("a finalized input with a default-type signature must finalize");
}

// A taproot input finalized elsewhere may carry an explicit SIGHASH_ALL key-spend signature with
// no PSBT_IN_SIGHASH_TYPE: like SIGHASH_DEFAULT, ALL commits to every output, so the finalizer
// must accept it.
#[test]
fn finalize_accepts_pre_finalized_taproot_sighash_all() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    // Declare SIGHASH_ALL so the signer embeds it, then finalize: the declaration is cleared
    // (BIP-174) and the final witness carries the explicit-ALL signature.
    let mut psbt = unsigned_psbt(vec![tr_input(public_key)]);
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::ALL);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let signed = signer.apply(sigs).unwrap().psbt();
    assert_eq!(signed.inputs[0].tap_key_sig.unwrap().sighash_type, TapSighashType::All);

    let mut finalized =
        Finalizer::new(signed.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap().psbt();
    let input = finalized.inputs.remove(0);
    assert!(input.sighash_type.is_none(), "finalization clears the declaration");

    // The input arrives as if combined from a third party: no declaration, explicit SIGHASH_ALL
    // in the final witness. Must finalize.
    let psbt = unsigned_psbt(vec![input]);
    Finalizer::new(psbt.try_resolve().unwrap())
        .unwrap()
        .finalize(&secp)
        .expect("an undeclared SIGHASH_ALL key-spend signature must finalize");
}

// With no declaration, an embedded SIGHASH_NONE key-spend signature must be rejected. The pair also
// pins that the interpreter surfaces a key-path spend as a Schnorr constraint at all, if it did
// not, this test would finalize instead of failing.
#[test]
fn finalize_rejects_undeclared_pre_finalized_taproot_sighash_none() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let mut psbt = unsigned_psbt(vec![tr_input(public_key)]);
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::from(TapSighashType::None));
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let signed = signer.apply(sigs).unwrap().psbt();
    assert_eq!(signed.inputs[0].tap_key_sig.unwrap().sighash_type, TapSighashType::None);

    let mut finalized =
        Finalizer::new(signed.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap().psbt();
    let input = finalized.inputs.remove(0);
    assert!(input.sighash_type.is_none(), "finalization clears the declaration");

    // The input arrives as if combined from a third party: no declaration, SIGHASH_NONE in the
    // final witness.
    let psbt = unsigned_psbt(vec![input]);
    let error = Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap_err();
    match error.as_slice() {
        [FinalizeError::SignatureSighashType(error)] => {
            assert_eq!(error.input_index, 0);
            assert_eq!(error.source, psbt_v2::SignatureSource::FinalScript);
            assert_eq!(error.got, psbt_v2::PsbtSighashType::from(TapSighashType::None));
            assert_eq!(error.declared, None);
        }
        other => panic!("expected a sighash type error, got {:?}", other),
    }
}

// A previously finalized input carries a SIGHASH_NONE signature, which commits to no output. An
// attacker substitutes the outputs, declares SIGHASH_ALL, and hands the PSBT back: the finalizer
// must reject the signature inside the final witness instead of trusting the final scripts it is
// handed (BIP-174).
#[test]
fn finalize_rejects_pre_finalized_sighash_mismatch() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0)]);
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::from(EcdsaSighashType::None));
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let mut psbt = signer.apply(sigs).unwrap().psbt();

    // Substitute the output, declare SIGHASH_ALL, and move the signature into the final witness.
    psbt.outputs[0].amount = Amount::from_sat(1);
    let (&pubkey, sig) = psbt.inputs[0].partial_sigs.iter().next().unwrap();
    let sig = *sig;
    psbt.inputs[0].partial_sigs.clear();
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::ALL);
    psbt.inputs[0].final_script_witness =
        Some(Witness::from_slice(&[sig.to_vec(), pubkey.to_bytes()]));

    let error = Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap_err();
    match error.as_slice() {
        [FinalizeError::SignatureSighashType(error)] => {
            assert_eq!(error.input_index, 0);
            assert_eq!(error.source, psbt_v2::SignatureSource::FinalScript);
            assert_eq!(error.got, psbt_v2::PsbtSighashType::from(EcdsaSighashType::None));
            assert_eq!(error.declared, Some(psbt_v2::PsbtSighashType::ALL));
        }
        other => panic!("expected a sighash type error, got {:?}", other),
    }
}

// The same attack without any declared sighash type: a signature that does not commit to every
// output must be declared explicitly, so the finalizer rejects it either way.
#[test]
fn finalize_rejects_undeclared_pre_finalized_sighash_none() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0)]);
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::from(EcdsaSighashType::None));
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let mut psbt = signer.apply(sigs).unwrap().psbt();

    psbt.outputs[0].amount = Amount::from_sat(1);
    let (&pubkey, sig) = psbt.inputs[0].partial_sigs.iter().next().unwrap();
    let sig = *sig;
    psbt.inputs[0].partial_sigs.clear();
    psbt.inputs[0].sighash_type = None;
    psbt.inputs[0].final_script_witness =
        Some(Witness::from_slice(&[sig.to_vec(), pubkey.to_bytes()]));

    let error = Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap_err();
    match error.as_slice() {
        [FinalizeError::SignatureSighashType(error)] => {
            assert_eq!(error.input_index, 0);
            assert_eq!(error.source, psbt_v2::SignatureSource::FinalScript);
            assert_eq!(error.got, psbt_v2::PsbtSighashType::from(EcdsaSighashType::None));
            assert_eq!(error.declared, None);
        }
        other => panic!("expected a sighash type error, got {:?}", other),
    }
}

// A pre-finalized input whose witness signature matches the declared sighash type finalizes
// normally: the check only rejects mismatches.
#[test]
fn finalize_accepts_pre_finalized_matching_sighash_type() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0)]);
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::ALL);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let mut psbt = signer.apply(sigs).unwrap().psbt();

    let (&pubkey, sig) = psbt.inputs[0].partial_sigs.iter().next().unwrap();
    let sig = *sig;
    psbt.inputs[0].partial_sigs.clear();
    psbt.inputs[0].final_script_witness =
        Some(Witness::from_slice(&[sig.to_vec(), pubkey.to_bytes()]));

    let finalized = Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap();
    assert_eq!(
        finalized.inputs[0].final_script_witness.as_ref().unwrap(),
        &Witness::from_slice(&[sig.to_vec(), pubkey.to_bytes()])
    );
    assert!(finalized.inputs[0].sighash_type.is_none());
}

// `finalize_inputs` validates already-finalized inputs as well: the substituted-output attack
// cannot slip through the per-input entry point by leaving the malicious input unselected.
#[test]
fn finalize_inputs_rejects_pre_finalized_sighash_mismatch() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);
    let (second_keys, second_public_key) = user(2);

    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0), wpkh_input(second_public_key, 1)]);
    // Both inputs sign SIGHASH_NONE so the substituted output stays valid for input 1.
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::from(EcdsaSighashType::None));
    psbt.inputs[1].sighash_type = Some(psbt_v2::PsbtSighashType::from(EcdsaSighashType::None));
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let signer = signer.apply(sigs).unwrap();
    let sigs = signer.signing_set_unchecked([1]).unwrap().sign(&second_keys, &secp).unwrap();
    let mut psbt = signer.apply(sigs).unwrap().psbt();

    // Substitute the output, declare SIGHASH_ALL, and move the signature into the final witness.
    psbt.outputs[0].amount = Amount::from_sat(1);
    let (&pubkey, sig) = psbt.inputs[0].partial_sigs.iter().next().unwrap();
    let sig = *sig;
    psbt.inputs[0].partial_sigs.clear();
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::ALL);
    psbt.inputs[0].final_script_witness =
        Some(Witness::from_slice(&[sig.to_vec(), pubkey.to_bytes()]));

    let finalizer = Finalizer::new(psbt.try_resolve().unwrap()).unwrap();
    let error = finalizer
        .finalize_inputs(vec![finalizer.finalizable_input(1).unwrap()], &secp)
        .unwrap_err();
    match error.as_slice() {
        [FinalizeError::SignatureSighashType(error)] => assert_eq!(error.input_index, 0),
        other => panic!("expected a sighash type error, got {:?}", other),
    }
}

// A P2WSH witness ends with the witness script itself, which the interpreter strips before
// executing the rest of the stack. The sighash check must therefore catch the signature
// reported during script execution, not just signatures visible as raw witness items.
#[test]
fn finalize_rejects_pre_finalized_wsh_sighash_mismatch() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let mut psbt = unsigned_psbt(vec![wsh_input(public_key)]);
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::from(EcdsaSighashType::None));
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let mut psbt = signer.apply(sigs).unwrap().psbt();

    psbt.outputs[0].amount = Amount::from_sat(1);
    let (_, sig) = psbt.inputs[0].partial_sigs.iter().next().unwrap();
    let sig = *sig;
    let witness_script = psbt.inputs[0].witness_script.clone().unwrap();
    psbt.inputs[0].partial_sigs.clear();
    psbt.inputs[0].sighash_type = Some(psbt_v2::PsbtSighashType::ALL);
    // A P2WSH witness carries the witness script as its last item; a `pk()` script takes only
    // the signature as its argument, the key is inside the script.
    psbt.inputs[0].final_script_witness =
        Some(Witness::from_slice(&[sig.to_vec(), witness_script.to_bytes()]));

    let error = Finalizer::new(psbt.try_resolve().unwrap()).unwrap().finalize(&secp).unwrap_err();
    assert!(matches!(error.as_slice(), [FinalizeError::SignatureSighashType(_)]));
}

// Constructor rejects SIGHASH_SINGLE on an input with no matching output at the same index.
#[test]
fn new_rejects_sighash_single_missing_output() {
    let pk = PublicKey::from_slice(&[2u8; 33]).unwrap();
    let mut input = Input::new(&OutPoint::null());
    input.witness_utxo = Some(TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
    });
    input.sighash_type = Some(psbt_v2::PsbtSighashType::from(bitcoin::EcdsaSighashType::Single));

    let psbt = Psbt {
        global: {
            let mut g = psbt_v2::Global::default();
            g.input_count = psbt_v2::Count::from(1);
            g.output_count = psbt_v2::Count::from(0);
            g
        },
        inputs: vec![input],
        outputs: vec![],
    };

    match Finalizer::new(psbt.try_resolve().unwrap()) {
        Err(FinalizeError::SighashSingleMissingOutput { input_index }) => {
            assert_eq!(input_index, 0);
        }
        other => panic!("expected SighashSingleMissingOutput, got {:?}", other),
    }
}
