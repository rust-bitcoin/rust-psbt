// SPDX-License-Identifier: CC0-1.0

//! Implementation of the Extractor role as defined in [BIP-174].
//!
//! # Extractor Role
//!
//! > The Transaction Extractor does not need to know how to interpret scripts in order
//! > to extract the network serialized transaction.
//!
//! It is only possible to extract a transaction from a PSBT _after_ it has been finalized. However
//! the Extractor role may be fulfilled by a separate entity to the Finalizer hence this is a
//! separate module and does not require the "miniscript" feature be enabled.
//!
//! [BIP-174]: <https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki>

#[cfg(feature = "miniscript")]
use alloc::vec::Vec;
use core::fmt;

#[cfg(feature = "miniscript")]
use bitcoin::{Amount, Sequence};
use bitcoin::{FeeRate, Transaction, Txid};

use crate::error::{write_err, FeeError};
use crate::psbt::ResolvedPsbt;
#[cfg(feature = "miniscript")]
use crate::FundingUtxoError;

/// Implements the BIP-370 Extractor role.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Extractor(ResolvedPsbt);

impl Extractor {
    /// Creates an `Extractor`.
    ///
    /// An extractor can only accept a PSBT that has been finalized and where all the outputs'
    /// script pubkeys are non empty.
    ///
    /// Finalization here means the presence of final scripts only: no script or signature
    /// verification is performed. A PSBT assembled from finalized inputs contributed by other
    /// parties should first be passed through [`crate::Finalizer::finalize`], which validates the
    /// inputs and clears any dangling signing material, before extraction.
    ///
    /// # Silent payments
    ///
    /// BIP-375 has the extractor derive every silent payment output script and verify it against
    /// the ECDH shares and DLEQ proofs. That needs BIP-352 output derivation and BIP-374 proof
    /// verification, which this crate does not implement. An output script that has not been
    /// computed is rejected like any other empty output script.
    ///
    /// Callers must perform the full verification on the [`Psbt`](crate::psbt::Psbt) before calling this. The
    /// finalizer keeps the ECDH shares and DLEQ proofs but clears the fields that name input
    /// public keys, so those keys have to be recovered as a BIP-352 receiver does, from the
    /// spent outputs and the final scriptSig and witness.
    ///
    /// # Errors
    ///
    /// Returns [`ExtractError::MissingOutputScript`] on the first output with a 0-byte script
    /// pubkey.
    pub fn new(psbt: ResolvedPsbt) -> Result<Self, ExtractError> {
        if psbt.inputs.iter().any(|input| !input.is_finalized()) {
            return Err(ExtractError::PsbtNotFinalized);
        }
        if let Some(index) = psbt.outputs.iter().position(|output| output.script_pubkey.is_empty())
        {
            return Err(ExtractError::MissingOutputScript { index });
        }

        Ok(Self(psbt))
    }

    /// Returns this PSBT's unique identification.
    pub fn id(&self) -> Txid { self.0.id() }
}

impl Extractor {
    /// Extracts the finalized [`Transaction`] from the PSBT.
    ///
    /// Use [`extract_tx_with_fee_limit_unchecked`](Self::extract_tx_with_fee_limit_unchecked)
    /// or `extract_tx_with_fee_limit` (requires the `miniscript` feature) to
    /// additionally verify that the transaction's fee rate is within a limit.
    pub fn extract_tx(&self) -> Transaction { self.internal_extract_tx() }

    /// Extracts the finalized [`Transaction`] from the PSBT after authenticating
    /// every input's funding amount and verifying that the fee rate does not
    /// exceed `max_fee_rate`.
    ///
    /// Inputs that carry a [`non_witness_utxo`](crate::Input::non_witness_utxo)
    /// are self-authenticating (the txid is verified against the prevout).
    /// For inputs with only a [`witness_utxo`](crate::Input::witness_utxo), the
    /// final signature is verified against the claimed amount. Inputs that lack
    /// a verifiable signature, legacy (non-segwit) spends, `OP_TRUE`-style
    /// scripts, or any script without a signature check, are rejected with
    /// [`FundingUtxoError::NoVerifiableSignature`]; these inputs require a
    /// `non_witness_utxo`.
    ///
    /// Use [`extract_tx_with_fee_limit_unchecked`](Self::extract_tx_with_fee_limit_unchecked)
    /// to skip amount authentication.
    #[cfg(feature = "miniscript")]
    pub fn extract_tx_with_fee_limit<C: bitcoin::secp256k1::Verification>(
        &self,
        max_fee_rate: FeeRate,
        secp: &bitcoin::secp256k1::Secp256k1<C>,
    ) -> Result<Transaction, ExtractError> {
        use bitcoin::sighash::Prevouts;
        use miniscript::interpreter::SatisfiedConstraint;
        use miniscript::Interpreter;

        let tx = self.internal_extract_tx();
        let fee_err = |e| ExtractError::Fee(FeeError::FundingUtxo(e));

        // Collect all prevouts before verifying signatures. BIP-341
        // sighashes commit to every input amount, so Prevouts::All is
        // required for multi-input taproot. (Segwit v0 sighashes only use the
        // specific input's amount and ignore the extra entries, so All is
        // always correct.)
        let all_prevouts: Vec<_> = self
            .0
            .inputs
            .iter()
            .map(|input| {
                if input.non_witness_utxo.is_some() {
                    input.funding_utxo().map_err(fee_err)
                } else {
                    input
                        .witness_utxo
                        .as_ref()
                        .ok_or_else(|| fee_err(FundingUtxoError::MissingUtxo))
                }
            })
            .collect::<Result<_, _>>()?;
        let prevouts = Prevouts::All(&all_prevouts);

        let input_value = self.0.inputs.iter().enumerate().try_fold(0u64, |acc, (i, input)| {
            // If the full previous transaction is available its txid is
            // verified against the prevout by funding_utxo(), so the amount
            // is self-authenticating. Otherwise verify the final witness
            // signature commits to the claimed amount via the Interpreter.
            let amount = if input.non_witness_utxo.is_some() {
                input.funding_utxo().map_err(fee_err)?.value
            } else {
                let witness = input
                    .witness_utxo
                    .as_ref()
                    .ok_or_else(|| fee_err(FundingUtxoError::MissingUtxo))?;
                let empty = bitcoin::ScriptBuf::new();
                let script_sig = input.final_script_sig.as_deref().unwrap_or(&empty);
                let final_witness = input
                    .final_script_witness
                    .as_ref()
                    .ok_or_else(|| fee_err(FundingUtxoError::NoVerifiableSignature))?;
                let sequence = input.sequence.unwrap_or(Sequence::MAX);

                let interpreter = Interpreter::from_txdata(
                    &witness.script_pubkey,
                    script_sig,
                    final_witness,
                    sequence,
                    tx.lock_time,
                )
                .map_err(|_| fee_err(FundingUtxoError::NoVerifiableSignature))?;

                interpreter
                    .iter(secp, &tx, i, &prevouts)
                    .try_fold(false, |found, result| match result {
                        Ok(
                            SatisfiedConstraint::PublicKey { .. }
                            | SatisfiedConstraint::PublicKeyHash { .. },
                        ) => Ok(true),
                        // Hashlocks and timelocks do not commit to the
                        // input amount, so they cannot authenticate the
                        // funding value.
                        Ok(
                            SatisfiedConstraint::HashLock { .. }
                            | SatisfiedConstraint::RelativeTimelock { .. }
                            | SatisfiedConstraint::AbsoluteTimelock { .. },
                        ) => Ok(found),
                        Err(_) => Err(fee_err(FundingUtxoError::AmountMismatch)),
                    })
                    .and_then(|found| match found {
                        true => Ok(()),
                        false => Err(fee_err(FundingUtxoError::NoVerifiableSignature)),
                    })?;

                witness.value
            };
            acc.checked_add(amount.to_sat()).ok_or(ExtractError::Fee(FeeError::InputOverflow))
        })?;

        let output_value = self.0.outputs.iter().try_fold(0u64, |acc, output| {
            acc.checked_add(output.amount.to_sat())
                .ok_or(ExtractError::Fee(FeeError::OutputOverflow))
        })?;

        let fee = input_value
            .checked_sub(output_value)
            .map(Amount::from_sat)
            .ok_or(ExtractError::Fee(FeeError::Negative))?;
        let fee_rate = fee.div_by_weight_floor(tx.weight()).unwrap_or(FeeRate::MAX);
        if fee_rate > max_fee_rate {
            return Err(ExtractError::FeeTooHigh { fee: fee_rate, max: max_fee_rate });
        }
        Ok(tx)
    }

    /// Extracts the finalized [`Transaction`] from the PSBT and verifies that
    /// its fee rate does not exceed `max_fee_rate`, **without** authenticating
    /// funding amounts.
    ///
    /// Trusts the UTXO metadata as-is. Callers that have not independently
    /// verified the input amounts should prefer `extract_tx_with_fee_limit`
    /// (requires the `miniscript` feature) to guard against forged metadata.
    pub fn extract_tx_with_fee_limit_unchecked(
        &self,
        max_fee_rate: FeeRate,
    ) -> Result<Transaction, ExtractError> {
        let tx = self.internal_extract_tx();
        let fee = self.0.fee_unchecked().map_err(ExtractError::Fee)?;
        let fee_rate = fee.div_by_weight_floor(tx.weight()).unwrap_or(FeeRate::MAX);
        if fee_rate > max_fee_rate {
            return Err(ExtractError::FeeTooHigh { fee: fee_rate, max: max_fee_rate });
        }
        Ok(tx)
    }

    /// Builds the finalized transaction from the PSBT.
    ///
    /// This is infallible because [`Self::new`] guarantees the PSBT is finalized, the lock time
    /// has been resolved, and no output has an empty script pubkey.
    #[inline]
    fn internal_extract_tx(&self) -> Transaction {
        let lock_time = self.0.lock_time();

        Transaction {
            version: self.0.global.tx_version,
            lock_time,
            input: self.0.inputs.iter().map(|input| input.signed_tx_in()).collect(),
            output: self.0.outputs.iter().map(|ouput| ouput.tx_out()).collect(),
        }
    }
}

/// Error constructing an [`Extractor`] or extracting a transaction from a PSBT.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtractError {
    /// Attempted to construct an extractor from an unfinalized PSBT.
    PsbtNotFinalized,
    /// The output at index has an empty script pubkey.
    MissingOutputScript {
        /// Index of the offending output.
        index: usize,
    },
    /// Error calculating the fee.
    Fee(FeeError),
    /// The calculated fee rate exceeds the maximum.
    FeeTooHigh {
        /// Calculated fee rate.
        fee: FeeRate,
        /// Maximum allowable fee rate.
        max: FeeRate,
    },
}

impl fmt::Display for ExtractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PsbtNotFinalized => write!(f, "attempted to extract tx from an unfinalized PSBT"),
            Self::MissingOutputScript { index } =>
                write!(f, "output at index {} is missing the script pubkey", index),
            Self::Fee(ref e) => write_err!(f, "fee calculation"; e),
            Self::FeeTooHigh { fee, max } => write!(f, "fee {} is greater than max {}", fee, max),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ExtractError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Fee(ref e) => Some(e),
            Self::PsbtNotFinalized | Self::MissingOutputScript { .. } | Self::FeeTooHigh { .. } =>
                None,
        }
    }
}

#[cfg(test)]
#[cfg(feature = "silent-payments")]
mod tests {
    use alloc::vec;

    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, CompressedPublicKey, OutPoint, ScriptBuf, TxOut, Txid, Witness};

    use super::*;
    use crate::psbt::Psbt;
    use crate::{Count, Global, Input, Output};

    fn finalized_input() -> Input {
        let mut input = Input::new(&OutPoint { txid: Txid::all_zeros(), vout: 0 });
        input.witness_utxo =
            Some(TxOut { value: Amount::from_sat(50_000), script_pubkey: ScriptBuf::new() });
        let mut witness = Witness::new();
        witness.push(vec![0x01; 64]);
        input.final_script_witness = Some(witness);
        input
    }

    fn sp_output(script_pubkey: ScriptBuf) -> Output {
        let mut output = Output::new(TxOut { value: Amount::from_sat(40_000), script_pubkey });
        let key = CompressedPublicKey::from_slice(&[2; 33]).expect("valid compressed public key");
        output.sp_v0_info = Some(crate::SpV0Info::new(key, key));
        output
    }

    fn psbt_with(output: Output) -> Psbt {
        Psbt {
            global: {
                let mut g = Global::default();
                g.input_count = Count::from(1);
                g.output_count = Count::from(1);
                g
            },
            inputs: vec![finalized_input()],
            outputs: vec![output],
        }
    }

    #[test]
    fn extractor_rejects_empty_output_scripts() {
        let psbt = psbt_with(sp_output(ScriptBuf::new()));

        assert!(matches!(
            Extractor::new(psbt.try_resolve().unwrap()),
            Err(ExtractError::MissingOutputScript { .. })
        ))
    }

    #[test]
    fn extractor_accepts_computed_silent_payment_output_script() {
        let script = ScriptBuf::from_hex(
            "51201111111111111111111111111111111111111111111111111111111111111111",
        )
        .expect("failed to parse script from hex");
        let psbt = psbt_with(sp_output(script.clone()));

        let tx = Extractor::new(psbt.try_resolve().unwrap())
            .expect("extractor must accept a computed silent payment output")
            .extract_tx();

        assert_eq!(tx.output[0].script_pubkey, script);
    }
}

#[cfg(test)]
mod fee_rate_tests {
    use alloc::vec;

    use bitcoin::absolute::LockTime;
    use bitcoin::script::Builder;
    use bitcoin::transaction::Version;
    use bitcoin::{
        opcodes, Amount, FeeRate, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Witness,
    };

    use super::{ExtractError, Extractor};
    use crate::psbt::Psbt;
    use crate::{Count, Global, Input, Output};

    fn finalized_input_with_value(value: Amount) -> Input {
        let tx_out = TxOut { value, script_pubkey: ScriptBuf::new() };
        let funding_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![tx_out.clone()],
        };
        let txid = funding_tx.compute_txid();
        let mut input = Input::new(&OutPoint { txid, vout: 0 });
        input.witness_utxo = Some(tx_out);
        input.non_witness_utxo = Some(funding_tx);
        let mut witness = Witness::new();
        witness.push(vec![0x01; 64]);
        input.final_script_witness = Some(witness);
        input
    }

    fn finalized_input() -> Input { finalized_input_with_value(Amount::from_sat(50_000)) }

    fn plain_output() -> Output {
        Output::new(TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: Builder::new().push_opcode(opcodes::OP_TRUE).into_script(),
        })
    }

    fn psbt_with(output: Output) -> Psbt {
        Psbt {
            global: {
                let mut g = Global::default();
                g.input_count = Count::from(1);
                g.output_count = Count::from(1);
                g
            },
            inputs: vec![finalized_input()],
            outputs: vec![output],
        }
    }

    // Fee is 50_000 - 40_000 = 10_000 sats. The fee rate is computed independently here using the
    // correct formula; mutants that change the `/` operator or the `>` comparison in
    // `extract_tx` produce a different value or control flow.
    #[test]
    fn fee_rate_above_limit_errors() {
        let extractor = Extractor::new(psbt_with(plain_output()).try_resolve().unwrap())
            .expect("finalized psbt");
        let tx = extractor.extract_tx();
        let rate = 10_000_u64.saturating_mul(1000) / tx.weight().to_wu();
        let max = FeeRate::from_sat_per_kwu(rate - 1);

        match extractor.extract_tx_with_fee_limit_unchecked(max) {
            Err(ExtractError::FeeTooHigh { fee, max: m }) => {
                assert_eq!(fee, FeeRate::from_sat_per_kwu(rate));
                assert_eq!(m, max);
            }
            other => panic!("expected FeeTooHigh, got {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn fee_rate_equal_to_limit_is_ok() {
        let extractor = Extractor::new(psbt_with(plain_output()).try_resolve().unwrap())
            .expect("finalized psbt");
        let tx = extractor.extract_tx();
        let rate = 10_000_u64.saturating_mul(1000) / tx.weight().to_wu();

        assert!(extractor
            .extract_tx_with_fee_limit_unchecked(FeeRate::from_sat_per_kwu(rate))
            .is_ok());
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn fee_rate_above_limit_errors_authenticated() {
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        let extractor = Extractor::new(psbt_with(plain_output()).try_resolve().unwrap())
            .expect("finalized psbt");
        let tx = extractor.extract_tx();
        let rate = 10_000_u64.saturating_mul(1000) / tx.weight().to_wu();
        let max = FeeRate::from_sat_per_kwu(rate - 1);

        match extractor.extract_tx_with_fee_limit(max, &secp) {
            Err(ExtractError::FeeTooHigh { fee, max: m }) => {
                assert_eq!(fee, FeeRate::from_sat_per_kwu(rate));
                assert_eq!(m, max);
            }
            other => panic!("expected FeeTooHigh, got {:?}", other.map(|_| ())),
        }
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn fee_rate_equal_to_limit_is_ok_authenticated() {
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        let extractor = Extractor::new(psbt_with(plain_output()).try_resolve().unwrap())
            .expect("finalized psbt");
        let tx = extractor.extract_tx();
        let rate = 10_000_u64.saturating_mul(1000) / tx.weight().to_wu();

        assert!(extractor
            .extract_tx_with_fee_limit(FeeRate::from_sat_per_kwu(rate), &secp)
            .is_ok());
    }

    #[test]
    fn fee_rate_saturates_for_absurd_fee() {
        let mut psbt = psbt_with(plain_output());
        psbt.inputs[0] = finalized_input_with_value(Amount::from_sat(u64::MAX));
        let extractor = Extractor::new(psbt.try_resolve().unwrap()).expect("finalized psbt");

        assert!(extractor
            .extract_tx_with_fee_limit_unchecked(FeeRate::from_sat_per_kwu(u64::MAX - 1))
            .is_err());
    }

    #[cfg(feature = "miniscript")]
    #[test]
    fn fee_rate_saturates_for_absurd_fee_authenticated() {
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        let mut psbt = psbt_with(plain_output());
        psbt.inputs[0] = finalized_input_with_value(Amount::from_sat(u64::MAX));
        let extractor = Extractor::new(psbt.try_resolve().unwrap()).expect("finalized psbt");

        match extractor.extract_tx_with_fee_limit(FeeRate::from_sat_per_kwu(u64::MAX - 1), &secp) {
            Err(ExtractError::FeeTooHigh { fee, .. }) => assert_eq!(fee, FeeRate::MAX),
            other => panic!("expected FeeTooHigh, got {:?}", other.map(|_| ())),
        }
    }
}
