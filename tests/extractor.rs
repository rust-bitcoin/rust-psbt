// SPDX-License-Identifier: CC0-1.0

//! Integration tests for the Extractor role.

#![cfg(feature = "std")]

#[cfg(feature = "silent-payments")]
#[test]
fn extractor_rejects_silent_payment_output_without_script() {
    use psbt_v2::bitcoin::{OutPoint, Witness};
    use psbt_v2::{decode_from_slice, Count, ExtractError, Extractor, Global, Input, Output, Psbt};

    let mut bytes = Vec::new();

    bytes.push(0x01u8); // keylen = 1
    bytes.push(0x03u8); // PSBT_OUT_AMOUNT
    bytes.push(0x08u8); // valuelen = 8
    bytes.extend_from_slice(&100u64.to_le_bytes());

    let compressed_generator = [
        0x02u8, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ];
    bytes.push(0x01u8); // keylen = 1
    bytes.push(0x09u8); // PSBT_OUT_SP_V0_INFO
    bytes.push(0x42u8); // valuelen = 66
    bytes.extend_from_slice(&compressed_generator);
    bytes.extend_from_slice(&compressed_generator);
    bytes.push(0x00u8); // map terminator

    let output = decode_from_slice::<Output>(&bytes).expect("silent-payment output should decode");

    let mut input = Input::new(&OutPoint::null());
    let mut witness = Witness::new();
    witness.push([1u8]);
    input.final_script_witness = Some(witness);

    let mut global = Global::default();
    global.input_count = Count::from(1);
    global.output_count = Count::from(1);

    let psbt = Psbt { global, inputs: vec![input], outputs: vec![output] };

    assert!(
        matches!(
            Extractor::new(psbt.try_resolve().unwrap()),
            Err(ExtractError::MissingOutputScript { .. })
        ),
        "extractor must not emit an empty script for an unfinished silent-payment output"
    );
}
