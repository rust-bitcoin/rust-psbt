//! Custom test vectors that exercise edge cases discovered through LLM audits
//! or fuzzing, which are not present in any official BIP test vectors.

#![cfg(all(feature = "std", feature = "base64", feature = "serde", feature = "miniscript"))]

mod vectors;

make_check_case!(bipless);

mod valid {
    use super::bipless;

    #[test]
    fn psbtv2_empty_out_script() {
        bipless("Valid: PSBTv2 with present PSBT_OUT_SCRIPT field but empty script.");
    }

    #[test]
    fn strict_signer_with_no_funding_tx_fails() {
        bipless("Invalid: strict signer with no prevout full tx fails to sign non-p2tr input.");
    }

    #[test]
    fn strict_signer_with_funding_tx_succeeds() {
        bipless("Valid: strict signer with prevout full tx succeeds to produce low-R signature for non-p2tr input.");
    }

    #[test]
    fn bip32_derivation_too_short_does_not_panic_output_key_type_0x02() {
        bipless(
            "Invalid: PSBT v0 BIP32 derivation value too short (does not panic) [key type 0x02].",
        );
    }

    #[test]
    fn bip32_derivation_too_short_does_not_panic_input_key_type_0x06() {
        bipless(
            "Invalid: PSBT v0 BIP32 derivation value too short (does not panic) [key type 0x06].",
        );
    }
}
