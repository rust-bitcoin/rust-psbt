// SPDX-License-Identifier: CC0-1.0

//! BIP-375: Support for silent payments in PSBTs.
//!
//! This module provides type-safe wrapper for BIP-374 dleq proof field.

#[cfg(feature = "serde")]
use alloc::format;
use alloc::vec::Vec;
use core::fmt;

use bitcoin_consensus_encoding::{
    ArrayDecoder, BytesEncoder, Decoder, DecoderStatus, UnexpectedEofError,
};

use crate::{PsbtDecode, PsbtEncode};

/// A 64-byte DLEQ proof (BIP-374).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DleqProof(pub [u8; 64]);

#[cfg(feature = "serde")]
impl serde::Serialize for DleqProof {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&bitcoin::hex::DisplayHex::to_lower_hex_string(&self.0[..]))
        } else {
            serializer.serialize_bytes(&self.0[..])
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for DleqProof {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            struct HexVisitor;
            impl serde::de::Visitor<'_> for HexVisitor {
                type Value = DleqProof;

                fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                    f.write_str("a 64-byte hex string")
                }

                fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    use bitcoin::hex::FromHex;

                    if s.len() != 128 {
                        return Err(E::custom(format!(
                            "expected a 128-character hex string (64 bytes), got {} bytes",
                            s.len()
                        )));
                    }

                    let vec = Vec::<u8>::from_hex(s).map_err(E::custom)?;
                    DleqProof::try_from(vec).map_err(|e| {
                        E::custom(format!("expected {} bytes, got {}", e.expected, e.got))
                    })
                }
            }
            deserializer.deserialize_str(HexVisitor)
        } else {
            struct BytesVisitor;
            impl serde::de::Visitor<'_> for BytesVisitor {
                type Value = DleqProof;

                fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                    f.write_str("64 bytes")
                }

                fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
                where
                    E: serde::de::Error,
                {
                    DleqProof::try_from(v).map_err(|e| {
                        E::custom(format!("expected {} bytes, got {}", e.expected, e.got))
                    })
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
}

impl DleqProof {
    /// Returns the inner 64-byte array.
    pub fn as_bytes(&self) -> &[u8; 64] { &self.0 }
}

impl From<[u8; 64]> for DleqProof {
    fn from(bytes: [u8; 64]) -> Self { Self(bytes) }
}

impl AsRef<[u8]> for DleqProof {
    fn as_ref(&self) -> &[u8] { &self.0 }
}

impl TryFrom<&[u8]> for DleqProof {
    type Error = InvalidLengthError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        <[u8; 64]>::try_from(slice)
            .map(DleqProof)
            .map_err(|_| InvalidLengthError { got: slice.len(), expected: 64 })
    }
}

impl TryFrom<Vec<u8>> for DleqProof {
    type Error = InvalidLengthError;

    fn try_from(v: Vec<u8>) -> Result<Self, Self::Error> { Self::try_from(v.as_slice()) }
}

/// Error returned when a byte array has an invalid length for a dleq proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLengthError {
    /// The length that was provided.
    pub got: usize,
    /// The expected length.
    pub expected: usize,
}

impl fmt::Display for InvalidLengthError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "invalid length for BIP-375 type: got {}, expected {}", self.got, self.expected)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InvalidLengthError {}

impl PsbtEncode for DleqProof {
    type Encoder<'e>
        = BytesEncoder<'e>
    where
        Self: 'e;

    fn psbt_encoder(&self) -> Self::Encoder<'_> {
        BytesEncoder::without_length_prefix(self.as_bytes())
    }
}

/// Decoder for a [`DleqProof`].
#[derive(Debug, Default)]
pub struct DleqProofDecoder {
    inner: ArrayDecoder<64>,
}

impl Decoder for DleqProofDecoder {
    type Output = DleqProof;
    type Error = UnexpectedEofError;

    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<DecoderStatus, Self::Error> {
        self.inner.push_bytes(bytes)
    }

    fn end(self) -> Result<Self::Output, Self::Error> { self.inner.end().map(DleqProof::from) }

    fn read_limit(&self) -> usize { self.inner.read_limit() }
}

impl PsbtDecode for DleqProof {
    type Decoder = DleqProofDecoder;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_ref_returns_correct_slice() {
        let bytes = [0xAB; 64];
        let proof = DleqProof(bytes);
        let slice: &[u8] = proof.as_ref();
        assert_eq!(slice.len(), 64);
        assert_eq!(slice, &bytes);
    }

    #[test]
    fn read_limit_lifecycle() {
        use crate::encoding::encode_to_vec;

        let proof = DleqProof::from([0x42; 64]);
        let bytes = encode_to_vec(&proof);
        assert_eq!(bytes.len(), 64, "DleqProof encodes as 64 raw bytes");

        let mut decoder = DleqProofDecoder::default();
        assert_eq!(decoder.read_limit(), 64, "fresh decoder should request 64 bytes");

        let mut remaining = &bytes[..];
        assert!(decoder.push_bytes(&mut remaining).unwrap().is_ready());
        assert_eq!(decoder.read_limit(), 0, "completed decoder should request no bytes");
    }

    #[cfg(feature = "serde")]
    mod serde_tests {
        use alloc::string::ToString;

        use serde::de::value::{Error as ValueError, StrDeserializer};

        use super::DleqProof;

        #[test]
        fn oversized_hex_is_rejected() {
            let oversized = "00".repeat(1024 * 1024);
            let deserializer = StrDeserializer::<ValueError>::new(&oversized);
            let err = <DleqProof as serde::Deserialize>::deserialize(deserializer).unwrap_err();
            // Must be rejected by the length guard before decoding; without the guard the
            // input is decoded (1 MiB alloc) and rejected later by `try_from` instead.
            assert!(
                err.to_string().contains("128-character hex string"),
                "oversized hex rejected by the wrong path: {err}"
            );
        }

        #[test]
        fn valid_hex_deserializes() {
            let hex = "42".repeat(64);
            let deserializer = StrDeserializer::<ValueError>::new(&hex);
            let proof = <DleqProof as serde::Deserialize>::deserialize(deserializer).unwrap();
            assert_eq!(proof.as_bytes(), &[0x42; 64]);
        }
    }
}
