// SPDX-License-Identifier: CC0-1.0

//! Integration tests for fee-inflation safety checks in
//! [`Signer::signing_set`] and the extractor fee limit.
//!
//! The fee-inflation check ensures that either:
//! 1. Every input in the signing set is P2TR with a non-ANYONECANPAY sighash
//!    (each BIP-341 signature then commits to all input amounts), or
//! 2. Every input carries a structurally valid [`non_witness_utxo`] so each
//!    value can be cryptographically verified independently.

#![cfg(feature = "std")]

use std::collections::BTreeMap;

use bitcoin::opcodes;
#[cfg(feature = "miniscript")]
use bitcoin::opcodes::all::*;
use bitcoin::script::Builder;
use psbt_v2::bitcoin::absolute::LockTime;
use psbt_v2::bitcoin::bip32::KeySource;
use psbt_v2::bitcoin::hashes::{sha256d, Hash};
use psbt_v2::bitcoin::secp256k1::Secp256k1;
use psbt_v2::bitcoin::sighash::TapSighashType;
#[cfg(feature = "miniscript")]
use psbt_v2::bitcoin::taproot::{LeafVersion, TaprootBuilder};
use psbt_v2::bitcoin::transaction::Version;
#[cfg(feature = "miniscript")]
use psbt_v2::bitcoin::XOnlyPublicKey;
use psbt_v2::bitcoin::{
    Amount, FeeRate, Network, OutPoint, PrivateKey, PublicKey, ScriptBuf, Transaction, TxIn, TxOut,
    Txid,
};
#[cfg(feature = "miniscript")]
use psbt_v2::Finalizer;
use psbt_v2::{
    Creator, ExtractError, Extractor, FeeError, FundingUtxoError, Input, Output, Psbt,
    PsbtSighashType, SignError, Signer,
};

fn user(seed: u8) -> (BTreeMap<PublicKey, PrivateKey>, PublicKey) {
    let secp = Secp256k1::new();
    let secret_key = PrivateKey::new(
        bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap(),
        Network::Bitcoin,
    );
    let public_key = secret_key.public_key(&secp);
    (BTreeMap::from([(public_key, secret_key)]), public_key)
}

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

fn wpkh_input(public_key: PublicKey, vout: usize, funding: Funding) -> Input {
    let tx_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash().unwrap()),
    };
    let funding_tx = funding_tx(vout, tx_out.clone());
    let mut input = Input::new(&OutPoint { txid: funding_tx.compute_txid(), vout: vout as u32 });
    input.witness_utxo = Some(tx_out);
    if matches!(funding, Funding::Full) {
        input.non_witness_utxo = Some(funding_tx);
    }
    input.bip32_derivations.insert(public_key, KeySource::default());
    input
}

/// A P2TR key-path input worth 1,000 sats whose internal key is `public_key`'s,
/// recorded in `tap_key_origins`.
fn tr_input(public_key: PublicKey, vout: usize, funding: Funding) -> Input {
    let secp = Secp256k1::verification_only();
    let xonly = public_key.inner.x_only_public_key().0;
    let tx_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2tr(&secp, xonly, None),
    };
    let funding_tx = funding_tx(vout, tx_out.clone());
    let mut input = Input::new(&OutPoint { txid: funding_tx.compute_txid(), vout: vout as u32 });
    input.witness_utxo = Some(tx_out);
    if matches!(funding, Funding::Full) {
        input.non_witness_utxo = Some(funding_tx);
    }
    input.tap_internal_key = Some(xonly);
    input.tap_key_origins.insert(xonly, (vec![], KeySource::default()));
    input
}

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

fn witness_only(psbt: &mut Psbt) { psbt.inputs[0].non_witness_utxo = None; }

#[derive(Clone, Copy)]
enum Funding {
    Full,
    WitnessOnly,
}

/// Every input carries a full non-witness UTXO, fee-inflation protection passes.
#[test]
fn all_inputs_full_utxo_accepted() {
    let (_, public_key) = user(1);
    let input = wpkh_input(public_key, 0, Funding::Full);
    let psbt = unsigned_psbt(vec![input]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    assert!(signer.signing_set([0]).is_ok());
}

/// A P2TR input covers only all-Taproot signing sets: its signature may be
/// omitted from the final transaction via an alternative spending path, so it
/// cannot cover ECDSA inputs. With two witness-only ECDSA inputs the harvest
/// works -- each of two requests understates one input while the other's
/// signature stays valid -- so any set containing a witness-only ECDSA input
/// is rejected; only the all-Taproot subset signs, authenticated or not.
#[test]
fn authenticated_p2tr_covers_only_itself() {
    let (_, public_key) = user(1);
    let xonly = public_key.inner.x_only_public_key().0;
    let secp_verify = Secp256k1::verification_only();
    let tr_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2tr(&secp_verify, xonly, None),
    };
    let tr_funding = funding_tx(0, tr_out.clone());
    let mut tr = Input::new(&OutPoint { txid: tr_funding.compute_txid(), vout: 0 });
    tr.witness_utxo = Some(tr_out);
    tr.non_witness_utxo = Some(tr_funding);
    tr.tap_internal_key = Some(xonly);
    tr.tap_key_origins.insert(xonly, (vec![], KeySource::default()));

    let psbt = unsigned_psbt(vec![
        wpkh_input(public_key, 0, Funding::WitnessOnly),
        tr,
        wpkh_input(public_key, 1, Funding::WitnessOnly),
    ]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    // The all-Taproot subset passes: its only signature commits to all amounts.
    assert!(signer.signing_set([1]).is_ok());
    assert_eq!(
        signer.signing_set([0, 1]).unwrap_err(),
        SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo)
    );
    assert_eq!(
        signer.signing_set([0, 1, 2]).unwrap_err(),
        SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo)
    );
}

/// The authenticated P2TR input is genuine and shared. The victim controls only
/// a CHECKSIG leaf, while the coordinator holds the internal key and can spend
/// around the victim's taproot signature. The victim must therefore sign the
/// forged witness-only P2WPKH inputs itself. Each forged request is rejected by
/// the strict path.
#[test]
fn authenticated_p2tr_does_not_cover_forged_witness_only_inputs() {
    use psbt_v2::bitcoin::opcodes::all::OP_CHECKSIG;
    use psbt_v2::bitcoin::taproot::{LeafVersion, TaprootBuilder};

    let secp = Secp256k1::new();
    let (_, public_key) = user(1);
    let (_, attacker_public_key) = user(2);
    let victim_xonly = public_key.inner.x_only_public_key().0;
    let attacker_xonly = attacker_public_key.inner.x_only_public_key().0;

    // Genuine shared P2TR UTXO: the victim can spend its leaf, but the
    // coordinator can independently spend via the internal key.
    let leaf = Builder::new().push_x_only_key(&victim_xonly).push_opcode(OP_CHECKSIG).into_script();
    let leaf_hash = leaf.tapscript_leaf_hash();
    let spend_info = TaprootBuilder::new()
        .add_leaf(0, leaf.clone())
        .unwrap()
        .finalize(&secp, attacker_xonly)
        .unwrap();
    let tr_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
    };
    let tr_funding = funding_tx(0, tr_out.clone());
    let mut tr = Input::new(&OutPoint { txid: tr_funding.compute_txid(), vout: 0 });
    tr.witness_utxo = Some(tr_out);
    tr.non_witness_utxo = Some(tr_funding);
    tr.tap_internal_key = Some(attacker_xonly);
    tr.tap_merkle_root = spend_info.merkle_root();
    tr.tap_key_origins.insert(victim_xonly, (vec![leaf_hash], KeySource::default()));
    let control_block = spend_info.control_block(&(leaf.clone(), LeafVersion::TapScript)).unwrap();
    tr.tap_scripts.insert(control_block, (leaf, LeafVersion::TapScript));

    let honest = unsigned_psbt(vec![
        wpkh_input(public_key, 0, Funding::Full),
        wpkh_input(public_key, 1, Funding::Full),
        tr,
    ]);

    // Control: with every funding transaction supplied, strict signing succeeds.
    let signer = Signer::new(honest.clone().try_resolve().unwrap()).unwrap();
    assert!(signer.signing_all().is_ok());

    // Each forged request understates one P2WPKH input as zero and omits only
    // its `non_witness_utxo`, keeping the unsigned transaction unchanged.
    for target in 0..2 {
        let mut request = honest.clone();
        let hidden = &mut request.inputs[1 - target];
        hidden.non_witness_utxo = None;
        hidden.witness_utxo.as_mut().unwrap().value = Amount::ZERO;

        let signer = Signer::new(request.try_resolve().unwrap()).unwrap();
        assert_eq!(
            signer.signing_all().unwrap_err(),
            SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo),
            "forged request {target} must not pass the strict path",
        );
    }
}

/// A witness-only P2TR input passes the strict path on its own: every
/// signature the set can release is Taproot with a non-ANYONECANPAY sighash,
/// so each one commits to all input amounts regardless of authentication. A
/// set that also contains a witness-only ECDSA input is still rejected.
#[test]
fn witness_only_p2tr_signs_on_strict_path() {
    let (_, public_key) = user(1);
    let xonly = public_key.inner.x_only_public_key().0;
    let secp_verify = Secp256k1::verification_only();
    let tr_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2tr(&secp_verify, xonly, None),
    };
    let tr_funding = funding_tx(0, tr_out.clone());
    let mut tr = Input::new(&OutPoint { txid: tr_funding.compute_txid(), vout: 0 });
    tr.witness_utxo = Some(tr_out);
    tr.tap_internal_key = Some(xonly);
    tr.tap_key_origins.insert(xonly, (vec![], KeySource::default()));

    let wpkh = wpkh_input(public_key, 0, Funding::WitnessOnly);
    let psbt = unsigned_psbt(vec![wpkh, tr]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    // The witness-only P2TR input alone is protected: its signature commits to
    // all input amounts.
    assert!(signer.signing_set([1]).is_ok());
    // Mixed with a witness-only ECDSA input the set is rejected: the ECDSA
    // signature commits to its own amount only.
    assert_eq!(
        signer.signing_set([0, 1]).unwrap_err(),
        SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo)
    );
}

/// An all-Taproot signing set passes the strict path even when every member is
/// witness-only: each releasable signature commits to all input amounts, so a
/// forged witness-only claim invalidates every signature of the set.
#[test]
fn all_taproot_set_with_witness_only_members_signs() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    let psbt = unsigned_psbt(vec![
        tr_input(public_key, 0, Funding::WitnessOnly),
        tr_input(public_key, 1, Funding::WitnessOnly),
    ]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();

    let sigs = signer.signing_set([0, 1]).unwrap().sign(&keys, &secp).unwrap();
    assert_eq!(sigs.len(), 2);
}

/// An ANYONECANPAY sighash excludes a Taproot input from the protected rule:
/// its signature commits to no other input, so it anchors nothing. Rejected
/// with [`MissingNonWitnessUtxo`] on the strict path.
#[test]
fn anyonecanpay_taproot_excluded_from_protection() {
    let (_, public_key) = user(1);

    let mut input = tr_input(public_key, 0, Funding::WitnessOnly);
    input.sighash_type = Some(PsbtSighashType::from(TapSighashType::AllPlusAnyoneCanPay));
    let psbt = unsigned_psbt(vec![input]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();

    assert_eq!(
        signer.signing_set([0]).unwrap_err(),
        SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo)
    );
}

/// Without P2TR protection, a witness-only input is rejected with [`MissingNonWitnessUtxo`].
#[test]
fn witness_only_rejected_without_p2tr_protection() {
    let (_, public_key) = user(1);
    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0, Funding::Full)]);
    witness_only(&mut psbt);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    assert_eq!(
        signer.signing_set([0]).unwrap_err(),
        SignError::FundingUtxo(FundingUtxoError::MissingNonWitnessUtxo)
    );
}

/// Without P2TR protection, a non-witness UTXO whose txid does not match the prevout is
/// rejected with [`MismatchingTxid`].
#[test]
fn mismatched_txid_rejected() {
    let (_, public_key) = user(1);
    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0, Funding::Full)]);
    // Corrupt the txid so it no longer matches the prevout.
    let mut bad_tx = psbt.inputs[0].non_witness_utxo.clone().unwrap();
    bad_tx.version = Version::ONE; // changes compute_txid()
    psbt.inputs[0].non_witness_utxo = Some(bad_tx);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    assert_eq!(
        signer.signing_set([0]).unwrap_err(),
        SignError::FundingUtxo(FundingUtxoError::MismatchingTxid)
    );
}

/// Without P2TR protection, a non-witness UTXO that conflicts with the witness UTXO is
/// rejected with [`MismatchingUtxos`].
#[test]
fn mismatched_utxos_rejected() {
    let (_, public_key) = user(1);
    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0, Funding::Full)]);
    // Give the witness_utxo a conflicting value.
    let mut bad_witness = psbt.inputs[0].witness_utxo.clone().unwrap();
    bad_witness.value = Amount::from_sat(2_000);
    psbt.inputs[0].witness_utxo = Some(bad_witness);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    assert_eq!(
        signer.signing_set([0]).unwrap_err(),
        SignError::FundingUtxo(FundingUtxoError::MismatchingUtxos)
    );
}

/// [`signing_set_unchecked`] skips the fee-inflation check entirely, witness-only inputs are accepted.
#[test]
fn signing_set_unchecked_skips_fee_inflation_check() {
    let (_, public_key) = user(1);
    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0, Funding::Full)]);
    witness_only(&mut psbt);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    assert!(signer.signing_set_unchecked([0]).is_ok());
}

/// When fee-inflation protection is satisified (all full UTXOs), the constructed [`SigningSet`]
/// can produce signatures normally.
#[test]
fn protected_inputs_can_be_signed() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);
    let psbt = unsigned_psbt(vec![wpkh_input(public_key, 0, Funding::Full)]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set([0]).unwrap().sign(&keys, &secp).unwrap();
    assert!(!sigs[0].is_empty());
    let psbt = signer.apply(sigs).unwrap().psbt();
    assert_eq!(psbt.inputs[0].partial_sigs.len(), 1);
}

/// P2TR non-ACP sighash requires [`Prevouts::All`], every PSBT input must have funding UTXO
/// data. A missing UTXO on an input outside the signing set must not panic; it must return
/// a [`FundingUtxo`](SignError::FundingUtxo) error from [`sign`](SigningSet::sign).
#[test]
fn p2tr_prevouts_all_requires_funding_utxo_on_every_input() {
    let (keys, public_key) = user(1);
    let xonly = public_key.inner.x_only_public_key().0;
    let secp_verify = Secp256k1::verification_only();

    // Input 0: P2TR with its own non-witness UTXO (an authenticated protector).
    let tr_out = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::new_p2tr(&secp_verify, xonly, None),
    };
    let tr_funding = funding_tx(0, tr_out.clone());
    let mut tr = Input::new(&OutPoint { txid: tr_funding.compute_txid(), vout: 0 });
    tr.witness_utxo = Some(tr_out);
    tr.non_witness_utxo = Some(tr_funding);
    tr.tap_internal_key = Some(xonly);
    tr.tap_key_origins.insert(xonly, (vec![], KeySource::default()));

    // Input 1: empty, no UTXO data at all.
    let empty = Input::new(&OutPoint {
        txid: Txid::from_raw_hash(sha256d::Hash::from_byte_array([0xab; 32])),
        vout: 0,
    });

    let psbt = unsigned_psbt(vec![tr, empty]);
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();

    // signing_set succeeds: the set is all-P2TR non-ANYONECANPAY, so the
    // non-witness loop is skipped for input 1.
    let secp = Secp256k1::new();
    let set = signer.signing_set([0]).unwrap();
    // signing must fail because input 1 has no UTXO for Prevouts::All.
    assert_eq!(
        set.sign(&keys, &secp).unwrap_err(),
        SignError::FundingUtxo(FundingUtxoError::MissingUtxo)
    );
}

/// A forged low-value non-witness UTXO whose txid does not match the
/// prevout does not bypass the extractor fee cap:
/// `extract_tx_with_fee_limit_unchecked` fails closed, while `extract_tx`
/// never consults the forged record.
#[test]
fn extract_fee_limit_rejects_forged_non_witness_utxo() {
    let (_, public_key) = user(1);
    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0, Funding::Full)]);
    let real_txid = psbt.inputs[0].previous_txid;

    // Forge a low-value non-witness UTXO for a different transaction.
    let forged = funding_tx(
        0,
        TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash().unwrap()),
        },
    );
    psbt.inputs[0].non_witness_utxo = Some(forged);
    // Dummy final record; the extractor does not verify signatures.
    psbt.inputs[0].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));

    let extractor = Extractor::new(psbt.try_resolve().unwrap()).unwrap();
    assert_eq!(
        extractor.extract_tx_with_fee_limit_unchecked(FeeRate::BROADCAST_MIN).unwrap_err(),
        ExtractError::Fee(FeeError::FundingUtxo(FundingUtxoError::MismatchingTxid))
    );
    // The extracted transaction spends the real prevout, not the forged record.
    assert_eq!(extractor.extract_tx().input[0].previous_output.txid, real_txid);
}

/// A forged non-witness UTXO survives a serde round-trip (serde performs no
/// txid validation), but the extractor fee limit still rejects the
/// deserialized PSBT.
#[cfg(feature = "serde")]
#[test]
fn serde_deserialized_forged_utxo_fails_fee_limit() {
    let (_, public_key) = user(1);
    let mut psbt = unsigned_psbt(vec![wpkh_input(public_key, 0, Funding::Full)]);
    let forged = funding_tx(
        0,
        TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash().unwrap()),
        },
    );
    psbt.inputs[0].non_witness_utxo = Some(forged);
    psbt.inputs[0].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));

    // Deserialization performs no txid check, the forged record round-trips untouched.
    let json = serde_json::to_string(&psbt).unwrap();
    let deserialized: Psbt = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.inputs[0].non_witness_utxo, psbt.inputs[0].non_witness_utxo);

    let extractor = Extractor::new(deserialized.try_resolve().unwrap()).unwrap();
    assert_eq!(
        extractor.extract_tx_with_fee_limit_unchecked(FeeRate::BROADCAST_MIN).unwrap_err(),
        ExtractError::Fee(FeeError::FundingUtxo(FundingUtxoError::MismatchingTxid))
    );
}

/// A finalized, fully-signed P2WPKH PSBT whose witness UTXO amount has been
/// lowered bypasses the extractor fee cap because [`Input::funding_utxo`]
/// trusts a lone [`witness_utxo`] without authenticating the amount against
/// the final signature.
///
/// The extracted transaction is identical to the honest one; BIP-143
/// signatures commit to the *real* amount, so the transaction remains valid on
/// chain with the original high fee.
#[cfg(feature = "miniscript")]
#[test]
fn extract_fee_limit_spoofed_by_forged_witness_utxo() {
    use psbt_v2::{Finalizer, Signer};

    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);

    // Build a P2WPKH funding output worth 10_000_000 sats.
    let real_amount = Amount::from_sat(10_000_000);
    let tx_out = TxOut {
        value: real_amount,
        script_pubkey: ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash().unwrap()),
    };
    let funding = funding_tx(0, tx_out.clone());
    let prevout = OutPoint { txid: funding.compute_txid(), vout: 0 };

    let mut input = Input::new(&prevout);
    input.witness_utxo = Some(tx_out.clone());
    input.non_witness_utxo = Some(funding);
    input.bip32_derivations.insert(public_key, KeySource::default());

    // Output: 1_000 sats. Real fee = 10_000_000 - 1_000 = 9_999_000 sats.
    let output = Output::new(TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
    });

    let psbt = Creator::new()
        .constructor_modifiable()
        .input(input)
        .expect("lock time must be determinable")
        .output(output)
        .expect("fixture output must be valid")
        .psbt();

    // Sign and finalize.
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let signed = signer.apply(sigs).unwrap();
    // Use `finalizer` directly: the Signer -> Finalizer transition uses `miniscript`.
    let finalized = Finalizer::new(signed.psbt().try_resolve().unwrap())
        .unwrap()
        .finalize(&Secp256k1::verification_only())
        .unwrap();

    // Honest extraction with a moderate fee cap must reject the 9_999_000 sat
    // fee (fee rate ~28M sat/kwu).
    let max_fee = FeeRate::from_sat_per_kwu(500);
    let honest = finalized.psbt();
    let extractor = Extractor::new(honest.clone().try_resolve().unwrap()).unwrap();
    assert!(matches!(
        extractor.extract_tx_with_fee_limit(max_fee, &secp).unwrap_err(),
        ExtractError::FeeTooHigh { .. }
    ));

    // The extracted transaction matches the honest PSBT's structure.
    let honest_tx = extractor.extract_tx();
    assert_eq!(honest_tx.input.len(), 1);
    assert_eq!(honest_tx.output.len(), 1);
    assert_eq!(honest_tx.output[0].value, Amount::from_sat(1_000));

    // Witness-only success path: strip `non_witness_utxo` but keep the honest
    // amount. The signature commits to 10_000_000 sats, so the interpreter
    // must accept the input, and the real fee must trigger the cap.
    let mut witness_only = honest.clone();
    witness_only.inputs[0].non_witness_utxo = None;
    let extractor = Extractor::new(witness_only.try_resolve().unwrap()).unwrap();
    assert!(matches!(
        extractor.extract_tx_with_fee_limit(max_fee, &secp).unwrap_err(),
        ExtractError::FeeTooHigh { .. }
    ));

    // Attacker tampers: strip `non_witness_utxo`, lower `witness_utxo.value`.
    let mut tampered = honest;
    tampered.inputs[0].non_witness_utxo = None;
    let forged_amount = Amount::from_sat(1_100);
    tampered.inputs[0].witness_utxo =
        Some(TxOut { value: forged_amount, script_pubkey: tx_out.script_pubkey });

    let extractor = Extractor::new(tampered.try_resolve().unwrap()).unwrap();
    // The extractor now verifies the signature against the claimed amount before computing
    // the fee. The signature commits to 10_000_000 sats, not 1_100, so authentication fails.
    let err = extractor.extract_tx_with_fee_limit(max_fee, &secp).unwrap_err();
    assert!(matches!(
        err,
        ExtractError::Fee(FeeError::FundingUtxo(FundingUtxoError::AmountMismatch))
    ));

    // The honest transaction can still be extracted (without fee check), it hasn't been
    // modified, only the PSBT metadata was tampered.
    let honest_tx2 = extractor.extract_tx();
    assert_eq!(honest_tx2, honest_tx);
}

/// A finalized witness-only P2TR key-path spend with a high fee: the
/// interpreter must accept the input (the Schnorr signature commits to the
/// BIP-341 sighash which includes all input amounts), then the fee cap must
/// reject the transaction.
#[cfg(feature = "miniscript")]
#[test]
fn extract_fee_limit_accepts_witness_only_p2tr_key_spend() {
    let secp = Secp256k1::new();
    let (keys, public_key) = user(1);
    let xonly = public_key.inner.x_only_public_key().0;

    let tx_out = TxOut {
        value: Amount::from_sat(10_000_000),
        script_pubkey: ScriptBuf::new_p2tr(&secp, xonly, None),
    };
    let funding = funding_tx(0, tx_out.clone());
    let mut input = Input::new(&OutPoint { txid: funding.compute_txid(), vout: 0 });
    input.witness_utxo = Some(tx_out);
    input.tap_internal_key = Some(xonly);
    input.tap_key_origins.insert(xonly, (vec![], KeySource::default()));

    let output = Output::new(TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
    });

    let psbt = Creator::new()
        .constructor_modifiable()
        .input(input)
        .expect("lock time must be determinable")
        .output(output)
        .expect("fixture output must be valid")
        .psbt();

    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&keys, &secp).unwrap();
    let signed = signer.apply(sigs).unwrap();
    let finalized =
        Finalizer::new(signed.psbt().try_resolve().unwrap()).unwrap().finalize(&secp).unwrap();

    let psbt = finalized.psbt();
    let extractor = Extractor::new(psbt.try_resolve().unwrap()).unwrap();
    let max_fee = FeeRate::from_sat_per_kwu(500);
    assert!(matches!(
        extractor.extract_tx_with_fee_limit(max_fee, &secp).unwrap_err(),
        ExtractError::FeeTooHigh { .. }
    ));
}

/// A finalized witness-only P2TR script-path (2-of-2 CHECKSIGADD) spend with
/// a high fee: the interpreter must accept both signatures via the multisig
/// leaf, then the fee cap must reject the transaction.
#[cfg(feature = "miniscript")]
#[test]
fn extract_fee_limit_accepts_witness_only_p2tr_script_spend() {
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
    let internal_key = XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap();
    let spend_info = TaprootBuilder::new()
        .add_leaf(0, leaf_script.clone())
        .unwrap()
        .finalize(&secp, internal_key)
        .unwrap();
    let tx_out = TxOut {
        value: Amount::from_sat(10_000_000),
        script_pubkey: ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
    };
    let funding = funding_tx(0, tx_out.clone());
    let mut input = Input::new(&OutPoint { txid: funding.compute_txid(), vout: 0 });
    input.witness_utxo = Some(tx_out);
    input.non_witness_utxo = Some(funding);
    input.tap_internal_key = Some(internal_key);
    input.tap_merkle_root = spend_info.merkle_root();
    let leaf_hash = leaf_script.tapscript_leaf_hash();
    input.tap_key_origins.insert(a_xonly, (vec![leaf_hash], KeySource::default()));
    input.tap_key_origins.insert(b_xonly, (vec![leaf_hash], KeySource::default()));
    let control_block = spend_info
        .control_block(&(leaf_script.clone(), LeafVersion::TapScript))
        .expect("leaf was added to the tree");
    input.tap_scripts.insert(control_block, (leaf_script, LeafVersion::TapScript));

    let output = Output::new(TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
    });

    let psbt = Creator::new()
        .constructor_modifiable()
        .input(input)
        .expect("lock time must be determinable")
        .output(output)
        .expect("fixture output must be valid")
        .psbt();

    // Both users sign the leaf.
    let signer = Signer::new(psbt.try_resolve().unwrap()).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&a_keys, &secp).unwrap();
    let signer = signer.apply(sigs).unwrap();
    let sigs = signer.signing_set_unchecked([0]).unwrap().sign(&b_keys, &secp).unwrap();
    let signed = signer.apply(sigs).unwrap();
    let finalized =
        Finalizer::new(signed.psbt().try_resolve().unwrap()).unwrap().finalize(&secp).unwrap();

    // Strip non_witness_utxo so the interpreter branch is exercised.
    let mut psbt = finalized.psbt();
    psbt.inputs[0].non_witness_utxo = None;

    let extractor = Extractor::new(psbt.try_resolve().unwrap()).unwrap();
    let max_fee = FeeRate::from_sat_per_kwu(500);
    assert!(matches!(
        extractor.extract_tx_with_fee_limit(max_fee, &secp).unwrap_err(),
        ExtractError::FeeTooHigh { .. }
    ));
}
