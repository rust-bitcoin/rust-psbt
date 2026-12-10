// SPDX-License-Identifier: CC0-1.0

//! Implementation of the Finalizer role as defined in [BIP-174].
//!
//! # Finalizer Role
//!
//! > For each input, the Input Finalizer determines if the input has enough data to pass validation.
//!
//! Determining if a PSBT has enough data to satisfy the spending conditions of all its inputs
//! requires usage of `rust-miniscript`.
//!
//! # Extractor Role
//!
//! > The Transaction Extractor does not need to know how to interpret scripts in order
//! > to extract the network serialized transaction.
//!
//! The Extractor role does not technically require `rust-miniscript` but since a PSBT must be

//! [BIP-174]: <https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki>

mod role;
mod satisfy;

use alloc::vec::Vec;

use bitcoin_consensus_encoding::CompactSizeEncoder;
use miniscript::miniscript::satisfy::Placeholder;
use miniscript::MiniscriptKey;

#[rustfmt::skip]                // Keep public exports separate.
pub use self::role::{FinalizableInput, FinalizeError, FinalizedPsbt, Finalizer, InputError};

pub(crate) trait ItemSize {
    fn size(&self) -> usize;
}

impl<Pk: MiniscriptKey> ItemSize for Placeholder<Pk> {
    fn size(&self) -> usize {
        match self {
            Self::Pubkey(_, size) => *size,
            Self::PubkeyHash(_, size) => *size,
            Self::EcdsaSigPk(_) | Self::EcdsaSigPkHash(_) => 73,
            Self::SchnorrSigPk(_, _, size) | Self::SchnorrSigPkHash(_, _, size) => size + 1, // +1 for the OP_PUSH
            Self::HashDissatisfaction
            | Self::Sha256Preimage(_)
            | Self::Hash256Preimage(_)
            | Self::Ripemd160Preimage(_)
            | Self::Hash160Preimage(_) => 33,
            Self::PushOne => 2, // On legacy this should be 1 ?
            Self::PushZero => 1,
            Self::TapScript(s) => s.len(),
            Self::TapControlBlock(cb) => cb.serialize().len(),
        }
    }
}

impl ItemSize for Vec<u8> {
    fn size(&self) -> usize { self.len() }
}

// Helper function to calculate witness size.
//
// The witness serialization format prefixes every stack item with a CompactSize
// (varint) length, and the whole stack with a varint item count. We account for
// all of them so the ranking used during taproot script-path selection is
// correct for pathological cases.
pub(crate) fn witness_size<T: ItemSize>(wit: &[T]) -> usize {
    wit.iter()
        .map(|item| {
            let raw_size = item.size();
            raw_size + CompactSizeEncoder::encoded_size(raw_size)
        })
        .sum::<usize>()
        + CompactSizeEncoder::encoded_size(wit.len())
}

#[cfg(test)]
mod tests {

    use alloc::{format, vec};
    use core::str::FromStr;

    use bitcoin::bip32::{IntoDerivationPath, Xpriv};
    use bitcoin::hashes::Hash as _;
    use bitcoin::script::Builder;
    use bitcoin::secp256k1::Secp256k1;
    use bitcoin::{
        absolute, opcodes, Amount, OutPoint, PublicKey, ScriptBuf, Sequence, TxOut, Txid, Witness,
    };
    use miniscript::miniscript::satisfy::SchnorrSigType;
    use miniscript::{Miniscript, Segwitv0};

    use super::*;
    use crate::map::input::{Input, InputBuilder};
    use crate::psbt::Psbt;
    use crate::roles::{Creator, Signer};
    use crate::{Count, Output, RequiredHeightLockTime};

    const TEST_XPRIV: &str =
        "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";

    #[test]
    fn new_rejects_taproot_key_sighash_mismatch() {
        let output_key = bitcoin::XOnlyPublicKey::from_slice(&[2u8; 32]).unwrap();
        let mut input = Input::new(&OutPoint::null());
        input.witness_utxo = Some(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new_p2tr(&Secp256k1::verification_only(), output_key, None),
        });
        input.sighash_type = Some(crate::PsbtSighashType::ALL);
        input.tap_key_sig = Some(bitcoin::taproot::Signature {
            signature: bitcoin::secp256k1::schnorr::Signature::from_slice(&[1u8; 64]).unwrap(),
            sighash_type: bitcoin::TapSighashType::Default,
        });
        let psbt = Psbt {
            global: {
                let mut g = crate::Global::default();
                g.input_count = Count::from(1);
                g.output_count = Count::from(1);
                g
            },
            inputs: alloc::vec![input],
            outputs: alloc::vec![Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
            })],
        };

        match Finalizer::new(psbt.try_resolve().unwrap()) {
            Err(FinalizeError::SignatureSighashType(e)) => {
                assert_eq!(e.input_index, 0);
                assert_eq!(e.source, crate::SignatureSource::TapKey);
                assert!(alloc::format!("{}", e).starts_with("input 0 taproot key-spend signature "));
            }
            other => panic!("expected a sighash type error, got {:?}", other),
        }
    }

    #[test]
    fn new_refuses_undeclared_sighash_none() {
        // SIGHASH_NONE commits to no output, so it needs an explicit PSBT_IN_SIGHASH_TYPE.
        let mut psbt = unsigned_psbt();
        psbt.inputs[0].sighash_type = Some(bitcoin::EcdsaSighashType::None.into());
        let mut signed = sign(psbt);
        signed.inputs[0].sighash_type = None;

        assert!(
            matches!(
                Finalizer::new(signed.try_resolve().unwrap()),
                Err(FinalizeError::SignatureSighashType(_))
            ),
            "finalizer must reject undeclared SIGHASH_NONE with a sighash type error"
        );
    }

    /// Returns the sighash type error `Finalizer::new` reports for `psbt`.
    fn sighash_type_error(psbt: Psbt) -> crate::SignatureSighashTypeError {
        match Finalizer::new(psbt.try_resolve().unwrap()) {
            Err(FinalizeError::SignatureSighashType(e)) => e,
            other => panic!("expected a sighash type error, got {:?}", other),
        }
    }

    fn ecdsa_sig(sighash_type: bitcoin::EcdsaSighashType) -> bitcoin::ecdsa::Signature {
        bitcoin::ecdsa::Signature {
            signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&[1u8; 64]).unwrap(),
            sighash_type,
        }
    }

    #[test]
    fn new_rejects_ecdsa_sighash_mismatch() {
        let mut psbt = unsigned_psbt();
        let pubkey = PublicKey::from_slice(&[2u8; 33]).unwrap();
        psbt.inputs[0].sighash_type = Some(crate::PsbtSighashType::ALL);
        psbt.inputs[0].partial_sigs.insert(pubkey, ecdsa_sig(bitcoin::EcdsaSighashType::None));

        let error = sighash_type_error(psbt);
        assert_eq!(error.source, crate::SignatureSource::Ecdsa(pubkey));
        assert_eq!(error.declared, Some(crate::PsbtSighashType::ALL));
    }

    #[test]
    fn new_rejects_undeclared_ecdsa_sighash_type() {
        // With no declared type, an ECDSA signature must use SIGHASH_ALL.
        let mut psbt = unsigned_psbt();
        psbt.inputs[0].partial_sigs.insert(
            PublicKey::from_slice(&[2u8; 33]).unwrap(),
            ecdsa_sig(bitcoin::EcdsaSighashType::None),
        );

        let error = sighash_type_error(psbt);
        assert_eq!(error.declared, None);
        assert!(alloc::format!("{}", error).starts_with("input 0 ECDSA signature for "));
    }

    #[test]
    fn new_rejects_more_input_maps_than_declared() {
        let mut psbt = signed_psbt();
        psbt.inputs.push(psbt.inputs[0].clone());

        let error = match Finalizer::new(psbt.try_resolve().unwrap()) {
            Err(error @ FinalizeError::InputCountMismatch { declared: 1, actual: 2 }) => error,
            other => panic!("expected an input count mismatch, got {:?}", other),
        };
        assert_eq!(
            alloc::format!("{}", error),
            "input count mismatch: global declares 1 inputs but 2 input maps are present"
        );
    }

    #[test]
    fn new_rejects_fewer_input_maps_than_declared() {
        let mut psbt = signed_psbt();
        psbt.global.input_count = Count::from(2);

        match Finalizer::new(psbt.try_resolve().unwrap()) {
            Err(FinalizeError::InputCountMismatch { declared: 2, actual: 1 }) => {}
            other => panic!("expected an input count mismatch, got {:?}", other),
        }
    }

    #[test]
    fn new_rejects_more_output_maps_than_declared() {
        let mut psbt = signed_psbt();
        psbt.outputs.push(psbt.outputs[0].clone());

        let error = match Finalizer::new(psbt.try_resolve().unwrap()) {
            Err(error @ FinalizeError::OutputCountMismatch { declared: 1, actual: 2 }) => error,
            other => panic!("expected an output count mismatch, got {:?}", other),
        };
        assert_eq!(
            alloc::format!("{}", error),
            "output count mismatch: global declares 1 outputs but 2 output maps are present"
        );
    }

    #[test]
    fn new_rejects_fewer_output_maps_than_declared() {
        let mut psbt = signed_psbt();
        psbt.global.output_count = Count::from(2);

        match Finalizer::new(psbt.try_resolve().unwrap()) {
            Err(FinalizeError::OutputCountMismatch { declared: 2, actual: 1 }) => {}
            other => panic!("expected an output count mismatch, got {:?}", other),
        }
    }

    /// Signs `psbt` with the fixture key (`TEST_XPRIV`).
    fn sign(psbt: Psbt) -> Psbt {
        let secp = Secp256k1::new();
        let xpriv = TEST_XPRIV.parse::<Xpriv>().unwrap();
        let signer = Signer::new(psbt.try_resolve().expect("test env, psbt should be well formed"))
            .expect("test env, psbt should be signable");
        let sigs = signer
            .signing_all_unchecked()
            .expect("test env, inputs should be well formed")
            .sign(&xpriv, &secp)
            .expect("signing should succeed");
        signer
            .apply(sigs)
            .expect("signature created in this same function, should be within bounds")
            .psbt()
    }

    /// Builds a signed P2WPKH PSBT: the fixture signed with `TEST_XPRIV`.
    fn signed_psbt() -> Psbt { sign(unsigned_psbt()) }

    /// Builds the unsigned P2WPKH PSBT fixture (before signing).
    fn unsigned_psbt() -> Psbt {
        let secp = Secp256k1::new();
        let xpriv = TEST_XPRIV.parse::<Xpriv>().unwrap();
        let path = "m/0".into_derivation_path().unwrap();
        let pk =
            PublicKey::new(xpriv.derive_priv(&secp, &path).unwrap().to_keypair(&secp).public_key());

        let mut input = Input::new(&OutPoint::null());
        input.witness_utxo = Some(TxOut {
            value: Amount::from_sat(123_456),
            script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
        });
        input.bip32_derivations.insert(pk, (xpriv.fingerprint(&secp), path));

        Creator::new()
            .constructor_modifiable()
            .input(input)
            .expect("lock time must be determinable")
            .output(Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            }))
            .expect("fixture output must be valid")
            .psbt()
    }

    #[test]
    fn finalize_enforces_declared_sighash_type() {
        let secp = Secp256k1::verification_only();

        // Sign with an explicit SIGHASH_NONE declaration and finalize: the final witness's
        // signature commits to none of the outputs. This is the positive case: the interpreter
        // check accepts the signature because it matches the input's declaration.
        let mut unsigned = unsigned_psbt();
        unsigned.inputs[0].sighash_type = Some(bitcoin::EcdsaSighashType::None.into());
        let mut finalized = Finalizer::new(sign(unsigned).try_resolve().unwrap())
            .unwrap()
            .finalize(&secp)
            .expect("a declared SIGHASH_NONE signature must finalize")
            .psbt();

        // With a fabricated contradicting declaration the final-script signature is rejected.
        // Finalization clears the input's declaration (BIP-174), so a declaration set on an
        // already-finalized input is the one the check honors.
        finalized.inputs[0].sighash_type = Some(crate::PsbtSighashType::ALL);
        let errors = Finalizer::new(finalized.try_resolve().unwrap())
            .unwrap()
            .finalize(&secp)
            .expect_err("SIGHASH_NONE signature must not pass a SIGHASH_ALL declaration");
        assert_eq!(errors.len(), 1);
        match &errors[0] {
            FinalizeError::SignatureSighashType(e) => {
                assert_eq!(e.input_index, 0);
                assert_eq!(e.source, crate::SignatureSource::FinalScript);
                assert_eq!(e.got, crate::PsbtSighashType::from(bitcoin::EcdsaSighashType::None));
                assert_eq!(e.declared, Some(crate::PsbtSighashType::ALL));
            }
            other => panic!("expected a sighash type error, got {:?}", other),
        }
    }

    #[test]
    fn finalize_skips_already_finalized_input() {
        // A finalized input must pass through the finalizer unchanged.
        let secp = Secp256k1::verification_only();
        let signed = signed_psbt();
        let finalized = Finalizer::new(signed.try_resolve().unwrap())
            .unwrap()
            .finalize(&secp)
            .expect("valid psbt must finalize")
            .psbt();

        // Finalizing again must leave the already-finalized input untouched.
        let out = Finalizer::new(finalized.clone().try_resolve().unwrap())
            .unwrap()
            .finalize(&secp)
            .unwrap()
            .psbt();

        assert_eq!(out.inputs[0], finalized.inputs[0]);
    }

    #[test]
    fn finalize_preserves_sequence_used_in_signature() {
        // Sign with a non-default sequence so the signature commits to it.
        let mut unsigned = unsigned_psbt();
        unsigned.inputs[0].sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);

        let secp = Secp256k1::verification_only();
        Finalizer::new(sign(unsigned).try_resolve().unwrap())
            .unwrap()
            .finalize(&secp)
            .expect("finalize must preserve the sequence the signature commits to");
    }

    #[test]
    fn finalize_preserves_lock_time_used_in_signature() {
        // Sign with a required height lock time so the signature commits to the lock time.
        let secp_signer = Secp256k1::new();
        let xpriv = TEST_XPRIV.parse::<Xpriv>().unwrap();
        let path = "m/0".into_derivation_path().unwrap();
        let pk = PublicKey::new(
            xpriv.derive_priv(&secp_signer, &path).unwrap().to_keypair(&secp_signer).public_key(),
        );

        let input = InputBuilder::new(&OutPoint::null())
            .segwit_fund(TxOut {
                value: Amount::from_sat(123_456),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            })
            .minimum_required_height_based_lock_time(
                RequiredHeightLockTime::from_consensus(800_000).unwrap(),
            )
            .build();
        let mut input = input;
        input.bip32_derivations.insert(pk, (xpriv.fingerprint(&secp_signer), path));
        input.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);

        let psbt = Creator::new()
            .constructor_modifiable()
            .input(input)
            .expect("lock time must be determinable")
            .output(Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            }))
            .expect("fixture output must be valid")
            .psbt();

        let secp = Secp256k1::verification_only();
        Finalizer::new(sign(psbt).try_resolve().unwrap())
            .unwrap()
            .finalize(&secp)
            .expect("finalize must preserve the lock time the signature commits to");
    }

    #[test]
    fn finalize_checks_time_lock_against_transaction_lock_time() {
        let secp = Secp256k1::new();
        let xpriv = TEST_XPRIV.parse::<Xpriv>().unwrap();
        let path = "m/0".into_derivation_path().unwrap();
        let sk = xpriv.derive_priv(&secp, &path).unwrap();
        let pk = PublicKey::new(sk.to_keypair(&secp).public_key());
        let origin = (xpriv.fingerprint(&secp), path);
        let time = absolute::Time::from_consensus(1_700_000_000).unwrap();

        let witness_script = Miniscript::<PublicKey, Segwitv0>::from_str(&format!(
            "and_v(v:pk({pk}),after(1700000000))"
        ))
        .unwrap()
        .encode();
        let mut input_0 = Input::new(&OutPoint::new(Txid::all_zeros(), 0));
        input_0.witness_utxo = Some(TxOut {
            value: Amount::from_sat(123_456),
            script_pubkey: ScriptBuf::new_p2wsh(&witness_script.wscript_hash()),
        });
        input_0.witness_script = Some(witness_script);
        input_0.bip32_derivations.insert(pk, origin.clone());
        input_0.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);

        let input_1 = InputBuilder::new(&OutPoint::new(Txid::all_zeros(), 1))
            .segwit_fund(TxOut {
                value: Amount::from_sat(123_456),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            })
            .minimum_required_time_based_lock_time(time)
            .build();
        let mut input_1 = input_1;
        input_1.bip32_derivations.insert(pk, origin);
        input_1.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);

        let psbt = Creator::new()
            .constructor_modifiable()
            .input(input_0)
            .expect("lock time must be determinable")
            .input(input_1)
            .expect("lock time must be determinable")
            .output(Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            }))
            .expect("fixture output must be valid")
            .psbt();
        assert_eq!(psbt.determine_lock_time().unwrap(), absolute::LockTime::from(time));

        let v_secp = Secp256k1::verification_only();
        Finalizer::new(sign(psbt).try_resolve().unwrap())
            .unwrap()
            .finalize(&v_secp)
            .expect("the transaction lock time meets input 0's time lock");
    }

    #[test]
    fn finalize_rejects_height_lock_in_time_locked_transaction() {
        let secp = Secp256k1::new();
        let xpriv = TEST_XPRIV.parse::<Xpriv>().unwrap();
        let path = "m/0".into_derivation_path().unwrap();
        let sk = xpriv.derive_priv(&secp, &path).unwrap();
        let pk = PublicKey::new(sk.to_keypair(&secp).public_key());
        let origin = (xpriv.fingerprint(&secp), path);
        let time = absolute::Time::from_consensus(1_700_000_000).unwrap();

        let witness_script = Miniscript::<PublicKey, Segwitv0>::from_str(&format!(
            "and_v(v:pk({pk}),after(800000))"
        ))
        .unwrap()
        .encode();
        let mut input_0 = Input::new(&OutPoint::new(Txid::all_zeros(), 0));
        input_0.witness_utxo = Some(TxOut {
            value: Amount::from_sat(123_456),
            script_pubkey: ScriptBuf::new_p2wsh(&witness_script.wscript_hash()),
        });
        input_0.witness_script = Some(witness_script);
        input_0.bip32_derivations.insert(pk, origin.clone());
        input_0.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);

        let input_1 = InputBuilder::new(&OutPoint::new(Txid::all_zeros(), 1))
            .segwit_fund(TxOut {
                value: Amount::from_sat(123_456),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            })
            .minimum_required_time_based_lock_time(time)
            .build();
        let mut input_1 = input_1;
        input_1.bip32_derivations.insert(pk, origin);
        input_1.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);

        let psbt = Creator::new()
            .constructor_modifiable()
            .input(input_0)
            .expect("lock time must be determinable")
            .input(input_1)
            .expect("lock time must be determinable")
            .output(Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            }))
            .expect("fixture output must be valid")
            .psbt();
        assert_eq!(psbt.determine_lock_time().unwrap(), absolute::LockTime::from(time));

        let v_secp = Secp256k1::verification_only();
        let result = Finalizer::new(sign(psbt).try_resolve().unwrap()).unwrap().finalize(&v_secp);
        assert!(result.is_err(), "a time-based transaction lock time cannot meet a height lock");
    }

    #[test]
    fn finalize_picks_branch_met_by_transaction_lock_time() {
        let secp = Secp256k1::new();
        let xpriv = TEST_XPRIV.parse::<Xpriv>().unwrap();
        let key = |path: &str| {
            let path = path.into_derivation_path().unwrap();
            let sk = xpriv.derive_priv(&secp, &path).unwrap();
            (PublicKey::new(sk.to_keypair(&secp).public_key()), (xpriv.fingerprint(&secp), path))
        };
        let (pk, origin) = key("m/0");
        let (pk_1, origin_1) = key("m/1");
        let time = absolute::Time::from_consensus(1_700_000_000).unwrap();

        // The height branch has the shorter witness, so a satisfier that wrongly takes it
        // as met prefers it.
        let witness_script = Miniscript::<PublicKey, Segwitv0>::from_str(&format!(
            "or_i(and_v(v:pk({pk}),after(1700000000)),and_v(v:pk({pk_1}),after(800000)))"
        ))
        .unwrap()
        .encode();
        let mut input_0 = Input::new(&OutPoint::new(Txid::all_zeros(), 0));
        input_0.witness_utxo = Some(TxOut {
            value: Amount::from_sat(123_456),
            script_pubkey: ScriptBuf::new_p2wsh(&witness_script.wscript_hash()),
        });
        input_0.witness_script = Some(witness_script);
        input_0.bip32_derivations.insert(pk, origin.clone());
        input_0.bip32_derivations.insert(pk_1, origin_1);
        input_0.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);

        let input_1 = InputBuilder::new(&OutPoint::new(Txid::all_zeros(), 1))
            .segwit_fund(TxOut {
                value: Amount::from_sat(123_456),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            })
            .minimum_required_time_based_lock_time(time)
            .build();
        let mut input_1 = input_1;
        input_1.bip32_derivations.insert(pk, origin);
        input_1.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);

        let psbt = Creator::new()
            .constructor_modifiable()
            .input(input_0)
            .expect("lock time must be determinable")
            .input(input_1)
            .expect("lock time must be determinable")
            .output(Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            }))
            .expect("fixture output must be valid")
            .psbt();
        assert_eq!(psbt.determine_lock_time().unwrap(), absolute::LockTime::from(time));

        let v_secp = Secp256k1::verification_only();
        let finalized = Finalizer::new(sign(psbt).try_resolve().unwrap())
            .unwrap()
            .finalize(&v_secp)
            .expect("the transaction lock time meets input 0's time branch");
        // The witness is `[sig, selector, script]`; `or_i` takes its first, time, branch on 1.
        let witness = finalized.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(witness.nth(1), Some(&[1u8][..]));
    }

    #[test]
    fn finalize_rejects_time_lock_on_input_with_final_sequence() {
        let secp = Secp256k1::new();
        let xpriv = TEST_XPRIV.parse::<Xpriv>().unwrap();
        let path = "m/0".into_derivation_path().unwrap();
        let sk = xpriv.derive_priv(&secp, &path).unwrap();
        let pk = PublicKey::new(sk.to_keypair(&secp).public_key());
        let origin = (xpriv.fingerprint(&secp), path);
        let time = absolute::Time::from_consensus(1_700_000_000).unwrap();

        let witness_script = Miniscript::<PublicKey, Segwitv0>::from_str(&format!(
            "and_v(v:pk({pk}),after(1700000000))"
        ))
        .unwrap()
        .encode();
        let mut input_0 = Input::new(&OutPoint::new(Txid::all_zeros(), 0));
        input_0.witness_utxo = Some(TxOut {
            value: Amount::from_sat(123_456),
            script_pubkey: ScriptBuf::new_p2wsh(&witness_script.wscript_hash()),
        });
        input_0.witness_script = Some(witness_script);
        input_0.bip32_derivations.insert(pk, origin.clone());
        // A missing sequence is `Sequence::MAX`, under which CLTV fails.

        let input_1 = InputBuilder::new(&OutPoint::new(Txid::all_zeros(), 1))
            .segwit_fund(TxOut {
                value: Amount::from_sat(123_456),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            })
            .minimum_required_time_based_lock_time(time)
            .build();
        let mut input_1 = input_1;
        input_1.bip32_derivations.insert(pk, origin);
        input_1.sequence = Some(Sequence::ENABLE_LOCKTIME_NO_RBF);

        let psbt = Creator::new()
            .constructor_modifiable()
            .input(input_0)
            .expect("lock time must be determinable")
            .input(input_1)
            .expect("lock time must be determinable")
            .output(Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            }))
            .expect("fixture output must be valid")
            .psbt();
        assert_eq!(psbt.determine_lock_time().unwrap(), absolute::LockTime::from(time));

        let v_secp = Secp256k1::verification_only();
        let result = Finalizer::new(sign(psbt).try_resolve().unwrap()).unwrap().finalize(&v_secp);
        assert!(result.is_err(), "CLTV fails on an input whose sequence is final");
    }

    #[test]
    fn finalize_rejects_older_on_input_with_final_sequence() {
        // An omitted sequence is `Sequence::MAX`, under which CSV fails.
        let secp = Secp256k1::new();
        let xpriv = TEST_XPRIV.parse::<Xpriv>().unwrap();
        let path = "m/0".into_derivation_path().unwrap();
        let sk = xpriv.derive_priv(&secp, &path).unwrap();
        let pk = PublicKey::new(sk.to_keypair(&secp).public_key());
        let origin = (xpriv.fingerprint(&secp), path);

        let witness_script =
            Miniscript::<PublicKey, Segwitv0>::from_str(&format!("and_v(v:pk({pk}),older(10))"))
                .unwrap()
                .encode();
        let mut input = Input::new(&OutPoint::new(Txid::all_zeros(), 0));
        input.witness_utxo = Some(TxOut {
            value: Amount::from_sat(123_456),
            script_pubkey: ScriptBuf::new_p2wsh(&witness_script.wscript_hash()),
        });
        input.witness_script = Some(witness_script);
        input.bip32_derivations.insert(pk, origin);
        // Omitted sequence defaults to Sequence::MAX — CSV is disabled, so older(10) fails.

        let psbt = Creator::new()
            .constructor_modifiable()
            .input(input)
            .expect("lock time must be determinable")
            .output(Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            }))
            .expect("fixture output must be valid")
            .psbt();

        let v_secp = Secp256k1::verification_only();
        let result = Finalizer::new(sign(psbt).try_resolve().unwrap()).unwrap().finalize(&v_secp);
        assert!(result.is_err(), "CSV fails on an input whose sequence is final");
    }

    #[test]
    fn witness_size_accounts_for_per_item_varint() {
        // Ten empty items are reported as 1 (only the count varint) when
        // per-item varints are omitted; in reality they serialize to 11 bytes.
        let ten_empty: Vec<Vec<u8>> = (0..10).map(|_| vec![]).collect();
        let one_short: Vec<Vec<u8>> = vec![vec![0u8; 5]];

        let ten_empty_size = witness_size(&ten_empty);
        let one_short_size = witness_size(&one_short);

        // The short witness must rank smaller, not the ten-empty one.
        assert!(
            one_short_size < ten_empty_size,
            "one 5-byte item ({one_short_size} b) must be smaller than ten empty items ({ten_empty_size} b)",
        );

        // Verify ten_empty matches the actual serialized witness size.
        let wit = Witness::from_slice(&ten_empty);
        assert_eq!(ten_empty_size, wit.size());

        // Verify one_short matches the actual serialized witness size.
        let wit = Witness::from_slice(&one_short);
        assert_eq!(one_short_size, wit.size());
    }

    #[test]
    fn witness_size_adds_op_push_byte_for_schnorr_sig() {
        let pk = PublicKey::from_slice(&[2u8; 33]).unwrap();
        let placeholder = Placeholder::<PublicKey>::SchnorrSigPk(
            pk,
            SchnorrSigType::KeySpend { merkle_root: None },
            64,
        );
        let size = witness_size(&[placeholder]);
        // 65 bytes item + 1 byte varint for item length + 1 byte varint for stack count.
        assert_eq!(size, 67);
    }

    #[test]
    fn finalize_satisfies_older_with_sufficient_sequence() {
        // A sequence of 10 blocks satisfies `older(10)`.
        let secp = Secp256k1::new();
        let xpriv = TEST_XPRIV.parse::<Xpriv>().unwrap();
        let path = "m/0".into_derivation_path().unwrap();
        let sk = xpriv.derive_priv(&secp, &path).unwrap();
        let pk = PublicKey::new(sk.to_keypair(&secp).public_key());
        let origin = (xpriv.fingerprint(&secp), path);

        let witness_script =
            Miniscript::<PublicKey, Segwitv0>::from_str(&format!("and_v(v:pk({pk}),older(10))"))
                .unwrap()
                .encode();
        let mut input = Input::new(&OutPoint::new(Txid::all_zeros(), 0));
        input.witness_utxo = Some(TxOut {
            value: Amount::from_sat(123_456),
            script_pubkey: ScriptBuf::new_p2wsh(&witness_script.wscript_hash()),
        });
        input.witness_script = Some(witness_script);
        input.bip32_derivations.insert(pk, origin);
        input.sequence = Some(Sequence::from_consensus(10));

        let psbt = Creator::new()
            .constructor_modifiable()
            .input(input)
            .expect("lock time must be determinable")
            .output(Output::new(TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&pk.wpubkey_hash().unwrap()),
            }))
            .expect("fixture output must be valid")
            .psbt();

        let v_secp = Secp256k1::verification_only();
        Finalizer::new(sign(psbt).try_resolve().unwrap())
            .unwrap()
            .finalize(&v_secp)
            .expect("the sequence meets the older(10) relative time lock");
    }
}
