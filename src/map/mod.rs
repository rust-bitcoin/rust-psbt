// SPDX-License-Identifier: CC0-1.0

//! Implementation of the "maps" concept defined in BIP-174.
//!
//! > The Partially Signed Bitcoin Transaction (PSBT) format consists of key-value maps.
//! > ...
//! > `<global-map> := <keypair>* 0x00`
//! > `<input-map> := <keypair>* 0x00`
//! > `<output-map> := <keypair>* 0x00`
//! > ...
//!
//! [BIP-174] defines each key-value pair as:
//!
//! - `<keypair> := <key> <value>`
//! - `<key> := <keylen> <keytype> <keydata>`
//!
//! This module provides the raw key types, decoders, encoders, and iterators
//! used by the global, input, and output map implementations.
//!
//! [BIP-174]: <https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki>

/// Combines two `Option<Foo>` fields.
///
/// Sets `self.thing` to be `Some(other.thing)` iff `self.thing` is `None`.
/// If `self.thing` already contains a value then this macro does nothing.
macro_rules! v2_combine_option {
    ($thing:ident, $slf:ident, $other:ident) => {
        if let (&None, Some($thing)) = (&$slf.$thing, $other.$thing) {
            $slf.$thing = Some($thing);
        }
    };
}

/// Combines two `BTreeMap` fields.
///
/// Inserts entries from `other.thing` that are absent from `self.thing`. When a key exists on both
/// sides the value in `self` is kept.
macro_rules! v2_combine_map {
    ($thing:ident, $slf:ident, $other:ident) => {
        for (key, value) in $other.$thing {
            if !$slf.$thing.contains_key(&key) {
                let _ = $slf.$thing.insert(key, value);
            }
        }
    };
}

/// PSBT count value (`PSBT_GLOBAL_INPUT_COUNT` / `PSBT_GLOBAL_OUTPUT_COUNT`).
pub mod count;
pub use count::Count;
/// Error types shared by map decoders.
pub mod error;
/// Validated hash-to-preimage map.
pub mod preimage_map;
pub use preimage_map::{PreimageMap, PreimageMismatchError};
/// Map-level framing: key-value framing and per-field encoder/decoder aliases.
pub(crate) mod framing;
/// The `global-map`.
pub mod global;
/// The `input-map`.
pub mod input;
/// The `output-map`.
pub mod output;
/// PSBT Proof of Reserves commitment (`PSBT_IN_POR_COMMITMENT`).
pub mod por_commitment;
pub use por_commitment::{PorCommitment, PorCommitmentDecodeError};
/// PSBT required height lock time (`PSBT_IN_REQUIRED_HEIGHT_LOCKTIME`).
pub mod required_height_lock_time;
#[cfg(feature = "serde")]
pub(crate) mod serde;
/// PSBT v0 (BIP-174) map encoders.
pub mod v0;
/// PSBT output index (`PSBT_IN_OUTPUT_INDEX`).
pub mod vout;
use alloc::collections::{btree_map, BTreeMap};
use alloc::vec::Vec;
use core::convert::{AsRef, TryFrom};
use core::fmt;
use core::ops::Deref;

use bitcoin::hex::DisplayHex;
use bitcoin::key::XOnlyPublicKey;
use bitcoin::ScriptBuf;
use bitcoin_consensus_encoding::{
    ArrayEncoder, ByteVecDecoder, BytesEncoder, CompactSizeEncoder, CompactSizeU64Decoder, Decoder,
    Decoder2, DecoderStatus, Encoder, Encoder2, Encoder3, EncoderStatus, ExactSizeEncoder,
    PrefixedBytesEncoder,
};
pub use required_height_lock_time::{RequiredHeightLockTime, RequiredHeightLockTimeError};
pub use vout::Vout;

use crate::consts::{PSBT_GLOBAL_PROPRIETARY, PSBT_SEPARATOR};
use crate::encoding::{PsbtDecode, PsbtEncode};
pub use crate::map::error::InvalidUnknownKeyError;
use crate::map::error::KeyDecodeError;
use crate::map::framing::KeyValueEncoder;

/// Encoder for the PSBT record separator (`0x00`).
///
/// Each PSBT map (global, input, output) is terminated by a single `0x00` byte
/// separating the key-value pairs from the next map or end-of-file.
pub struct SeparatorEncoder(ArrayEncoder<1>);

impl Default for SeparatorEncoder {
    fn default() -> Self { Self::new() }
}

impl SeparatorEncoder {
    /// Constructs an encoder that yields the single separator byte.
    pub fn new() -> Self { Self(ArrayEncoder::without_length_prefix([PSBT_SEPARATOR])) }
}

impl Encoder for SeparatorEncoder {
    fn current_chunk(&self) -> &[u8] { self.0.current_chunk() }

    fn advance(&mut self) -> EncoderStatus { self.0.advance() }
}

impl ExactSizeEncoder for SeparatorEncoder {
    // Preferred constant over `self.0.len()` because the second generates a mutant variant and the
    // former does not
    fn len(&self) -> usize { 1 }
}

/// The key of a key-value PSBT pair, in its raw byte form.
///
/// - `<key> := <keylen> <keytype> <keydata>`
///
/// We do not carry the `keylen` around, we just create the `VarInt` length when serializing and
/// deserializing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Key {
    /// The `keytype` of this PSBT map key (`keytype`).
    pub type_value: u64,
    /// The `keydata` itself in raw byte form.
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::hex_bytes"))]
    pub key: Vec<u8>,
}

impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "type: {:#x}, key: {:x}", self.type_value, self.key.as_hex())
    }
}

/// Default implementation for proprietary key subtyping
pub type ProprietaryType = u64;

/// Proprietary keys (i.e. keys starting with 0xFC byte) with their internal
/// structure according to BIP 174.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ProprietaryKey<Subtype = ProprietaryType>
where
    Subtype: Copy + From<u64> + Into<u64>,
{
    /// Proprietary type prefix used for grouping together keys under some
    /// application and avoid namespace collision
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::hex_bytes"))]
    pub prefix: Vec<u8>,
    /// Custom proprietary subtype
    pub subtype: Subtype,
    /// Additional key bytes (like serialized public key data etc)
    #[cfg_attr(feature = "serde", serde(with = "crate::map::serde::hex_bytes"))]
    pub key: Vec<u8>,
}

impl<Subtype> ProprietaryKey<Subtype>
where
    Subtype: Copy + From<u64> + Into<u64>,
{
    /// Constructs full [Key] corresponding to this proprietary key type
    pub fn to_key(&self) -> Key {
        Key { type_value: 0xFC, key: crate::encoding::encode_to_vec(self) }
    }
}

/// Error when attempting to construct a [`ProprietaryKey`] from a [`Key`]
/// whose type byte is not `0xFC` or whose key data is malformed.
#[derive(Debug)]
pub struct InvalidProprietaryKeyError;

impl fmt::Display for InvalidProprietaryKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid proprietary key")
    }
}

/// Value of an unknown PSBT key-value pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Unknown(pub Vec<u8>);

impl Deref for Unknown {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.0 }
}

impl AsRef<[u8]> for Unknown {
    fn as_ref(&self) -> &[u8] { &self.0 }
}

#[cfg(feature = "serde")]
impl crate::serde::Serialize for Unknown {
    fn serialize<S: crate::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        crate::map::serde::hex_bytes::serialize(&self.0, s)
    }
}

#[cfg(feature = "serde")]
impl<'de> crate::serde::Deserialize<'de> for Unknown {
    fn deserialize<D: crate::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        crate::map::serde::hex_bytes::deserialize(d).map(Unknown)
    }
}

/// Value of a proprietary PSBT key-value pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Proprietary(pub Vec<u8>);

impl Deref for Proprietary {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.0 }
}

impl AsRef<[u8]> for Proprietary {
    fn as_ref(&self) -> &[u8] { &self.0 }
}

#[cfg(feature = "serde")]
impl crate::serde::Serialize for Proprietary {
    fn serialize<S: crate::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        crate::map::serde::hex_bytes::serialize(&self.0, s)
    }
}

#[cfg(feature = "serde")]
impl<'de> crate::serde::Deserialize<'de> for Proprietary {
    fn deserialize<D: crate::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        crate::map::serde::hex_bytes::deserialize(d).map(Proprietary)
    }
}

/// Value of a preimage in a PSBT key-value pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Preimage(pub Vec<u8>);

impl Deref for Preimage {
    type Target = [u8];
    fn deref(&self) -> &[u8] { &self.0 }
}

impl AsRef<[u8]> for Preimage {
    fn as_ref(&self) -> &[u8] { &self.0 }
}

#[cfg(feature = "serde")]
impl crate::serde::Serialize for Preimage {
    fn serialize<S: crate::serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        crate::map::serde::hex_bytes::serialize(&self.0, s)
    }
}

#[cfg(feature = "serde")]
impl<'de> crate::serde::Deserialize<'de> for Preimage {
    fn deserialize<D: crate::serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        crate::map::serde::hex_bytes::deserialize(d).map(Preimage)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for InvalidProprietaryKeyError {}

impl<Subtype> TryFrom<Key> for ProprietaryKey<Subtype>
where
    Subtype: Copy + From<u64> + Into<u64>,
{
    type Error = InvalidProprietaryKeyError;

    /// Constructs a [`ProprietaryKey`] from a [`Key`].
    ///
    /// # Errors
    ///
    /// Returns `InvalidProprietaryKeyError` if `key` does not start with `0xFC`.
    fn try_from(key: Key) -> Result<Self, Self::Error> {
        if key.type_value != 0xFC {
            return Err(InvalidProprietaryKeyError);
        }

        let mut inner = Decoder2::<ByteVecDecoder, CompactSizeU64Decoder>::default();

        let mut bytes = key.key.as_slice();
        if inner.push_bytes(&mut bytes).map_err(|_| InvalidProprietaryKeyError)?.needs_more() {
            return Err(InvalidProprietaryKeyError);
        }

        let (prefix, subtype) = inner.end().map_err(|_| InvalidProprietaryKeyError)?;

        Ok(Self { prefix, subtype: subtype.into(), key: bytes.to_vec() })
    }
}

impl<Subtype> PsbtEncode for ProprietaryKey<Subtype>
where
    Subtype: Copy + From<u64> + Into<u64>,
{
    type Encoder<'e>
        = ProprietaryKeyEncoder<'e>
    where
        Self: 'e;

    fn psbt_encoder(&self) -> Self::Encoder<'_> {
        ProprietaryKeyEncoder::new(Encoder3::new(
            PrefixedBytesEncoder::new(&self.prefix),
            CompactSizeEncoder::new_u64(self.subtype.into()),
            BytesEncoder::without_length_prefix(&self.key),
        ))
    }
}

bitcoin_consensus_encoding::encoder_newtype_exact! {
    /// Encoder for the body of a raw PSBT [`ProprietaryKey`] (`<prefix> <subtype> <keydata>`,
    /// without the leading `0xFC` keytype).
    pub struct ProprietaryKeyEncoder<'e>(Encoder3<PrefixedBytesEncoder<'e>, CompactSizeEncoder, BytesEncoder<'e>>);
}

/// Iterator yielding proprietary key-value pair encoders.
pub(crate) struct ProprietaryKeyValueIter<'e>(
    pub(crate) btree_map::Iter<'e, ProprietaryKey, Proprietary>,
);

impl<'e> Iterator for ProprietaryKeyValueIter<'e> {
    type Item =
        KeyValueEncoder<Encoder2<CompactSizeEncoder, ProprietaryKeyEncoder<'e>>, BytesEncoder<'e>>;

    fn next(&mut self) -> Option<Self::Item> {
        let (key, value) = self.0.next()?;
        Some(KeyValueEncoder::from_sized_kv(
            Encoder2::new(CompactSizeEncoder::new_u64(PSBT_GLOBAL_PROPRIETARY), key.psbt_encoder()),
            BytesEncoder::without_length_prefix(value),
        ))
    }
}

/// Decoder for raw PSBT keys.
#[derive(Debug, Default)]
pub struct KeyDecoder {
    inner: ByteVecDecoder,
}

impl Decoder for KeyDecoder {
    type Output = Key;
    type Error = KeyDecodeError;

    fn push_bytes(&mut self, bytes: &mut &[u8]) -> Result<DecoderStatus, Self::Error> {
        self.inner.push_bytes(bytes).map_err(KeyDecodeError::Bytes)
    }

    fn end(self) -> Result<Self::Output, Self::Error> {
        let body = self.inner.end().map_err(KeyDecodeError::Bytes)?;

        if body.is_empty() {
            return Err(KeyDecodeError::Empty);
        }

        let mut rest: &[u8] = &body;
        let mut type_decoder = CompactSizeU64Decoder::new();
        type_decoder.push_bytes(&mut rest).map_err(KeyDecodeError::TypeValue)?;
        let type_value = type_decoder.end().map_err(KeyDecodeError::TypeValue)?;

        Ok(Key { type_value, key: rest.to_vec() })
    }

    fn read_limit(&self) -> usize { self.inner.read_limit() }
}

impl PsbtDecode for Key {
    type Decoder = KeyDecoder;
}

impl PsbtEncode for Key {
    type Encoder<'e> = KeyEncoder<'e>;

    fn psbt_encoder(&self) -> Self::Encoder<'_> { KeyEncoder::from_key(self) }
}

bitcoin_consensus_encoding::encoder_newtype_exact! {
    /// Encoder for raw PSBT keys.
    pub struct KeyEncoder<'e>(Encoder3<CompactSizeEncoder, CompactSizeEncoder, BytesEncoder<'e>>);
}

impl<'e> KeyEncoder<'e> {
    fn from_key(key: &'e Key) -> Self {
        let type_value_encoder = CompactSizeEncoder::new_u64(key.type_value);
        let body_len = type_value_encoder.len() + key.key.len();

        Self::new(Encoder3::new(
            CompactSizeEncoder::new(body_len),
            type_value_encoder,
            BytesEncoder::without_length_prefix(&key.key),
        ))
    }
}

/// Accessors shared by the concrete unknown-key newtypes.
pub(crate) trait UnknownKey {
    /// The raw PSBT key type value (`keytype`).
    fn type_value(&self) -> u64;
    /// The raw key data (`keydata`), without the type value.
    fn key_data(&self) -> &[u8];
}

/// Iterator over unknown key-value entries, yielding encoders.
pub(crate) struct UnknownKeyValueIter<'e, K: UnknownKey> {
    iter: btree_map::Iter<'e, K, Unknown>,
}

impl<'e, K: UnknownKey> UnknownKeyValueIter<'e, K> {
    pub(crate) fn new(map: &'e BTreeMap<K, Unknown>) -> Self { Self { iter: map.iter() } }
}

impl<'e, K: UnknownKey> Iterator for UnknownKeyValueIter<'e, K> {
    type Item = KeyValueEncoder<Encoder2<CompactSizeEncoder, BytesEncoder<'e>>, BytesEncoder<'e>>;

    fn next(&mut self) -> Option<Self::Item> {
        let (key, value) = self.iter.next()?;
        Some(KeyValueEncoder::from_sized_kv(
            Encoder2::new(
                CompactSizeEncoder::new_u64(key.type_value()),
                BytesEncoder::without_length_prefix(key.key_data()),
            ),
            BytesEncoder::without_length_prefix(value),
        ))
    }
}
pub(crate) type TapInternalKeyPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <XOnlyPublicKey as PsbtEncode>::Encoder<'e>>;
pub(crate) type ScriptPair<'e> =
    KeyValueEncoder<CompactSizeEncoder, <ScriptBuf as PsbtEncode>::Encoder<'e>>;

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use super::*;
    use crate::encoding::{decode_from_slice, encode_to_vec};

    // Bytes represent the "test_key" string in utf8
    const TEST_SUBKEYDATA: [u8; 8] = [0x74, 0x65, 0x73, 0x74, 0x5f, 0x6b, 0x65, 0x79];

    #[test]
    fn key_display_includes_type_and_keydata() {
        let key = Key { type_value: 0x02, key: vec![0xde, 0xad] };
        let s = format!("{}", key);
        assert!(s.contains("0x2"), "must contain type value: {}", s);
        assert!(s.contains("dead"), "must contain keydata hex: {}", s);
    }

    #[test]
    fn key_roundtrip() {
        let key = Key { type_value: 2, key: vec![1, 2, 3] };
        let bytes = encode_to_vec(&key);
        assert_eq!(decode_from_slice::<Key>(&bytes).unwrap(), key);
    }

    #[test]
    fn key_roundtrip_empty_keydata() {
        let key = Key { type_value: 0xFB, key: vec![] };
        let bytes = encode_to_vec(&key);
        assert_eq!(decode_from_slice::<Key>(&bytes).unwrap(), key);
    }

    #[test]
    fn key_roundtrip_multi_byte_type_value() {
        let key = Key { type_value: 0xFC01, key: vec![0xde, 0xad, 0xbe, 0xef] };
        let bytes = encode_to_vec(&key);
        assert_eq!(decode_from_slice::<Key>(&bytes).unwrap(), key);
    }

    #[test]
    fn key_decode_vector() {
        let bytes = [0x04, 0x02, 0x01, 0x02, 0x03];
        let key = decode_from_slice::<Key>(&bytes).unwrap();
        assert_eq!(key, Key { type_value: 2, key: vec![1, 2, 3] });
    }

    #[test]
    fn key_encode_vector() {
        let key = Key { type_value: 2, key: vec![1, 2, 3] };
        assert_eq!(encode_to_vec(&key), vec![0x04, 0x02, 0x01, 0x02, 0x03]);
    }

    #[test]
    fn key_decode_empty_is_error() {
        let err = decode_from_slice::<Key>(&[0x00]).unwrap_err();
        assert_eq!(err, bitcoin_consensus_encoding::DecodeError::Parse(KeyDecodeError::Empty));
    }

    #[test]
    fn key_decode_truncated_is_error() {
        // keylen=4 but only 2 body bytes are provided.
        let bytes = [0x04, 0x02, 0x01];
        assert!(decode_from_slice::<Key>(&bytes).is_err());
    }

    #[test]
    fn key_decoder_read_limit() {
        let mut decoder = KeyDecoder::default();
        assert_eq!(decoder.read_limit(), 1);

        let mut bytes: &[u8] = &[0x01, 0x0a];
        let status = decoder.push_bytes(&mut bytes).unwrap();
        assert!(status.is_ready());
        assert_eq!(decoder.read_limit(), 0);
    }

    #[test]
    fn proprietary_key_encodes() {
        let pk = ProprietaryKey::<ProprietaryType> {
            prefix: vec![1, 2, 3],
            subtype: 5,
            key: vec![9, 9],
        };
        assert_eq!(encode_to_vec(&pk), vec![0x03, 0x01, 0x02, 0x03, 0x05, 0x09, 0x09]);
    }

    #[test]
    fn proprietary_key_encodes_empty() {
        let pk = ProprietaryKey::<ProprietaryType> { prefix: vec![], subtype: 0, key: vec![] };
        assert_eq!(encode_to_vec(&pk), vec![0x00, 0x00]);
    }

    #[test]
    fn proprietary_key_encodes_no_prefix() {
        let prop_key =
            ProprietaryKey { prefix: vec![], subtype: 2u64, key: TEST_SUBKEYDATA.to_vec() };
        let bytes = encode_to_vec(&prop_key);

        assert_eq!(bytes, vec![0x00, 0x02, 0x74, 0x65, 0x73, 0x74, 0x5f, 0x6b, 0x65, 0x79]);
    }

    #[test]
    fn proprietary_key_encodes_no_key() {
        let prop_key =
            ProprietaryKey { prefix: "prefix".as_bytes().to_vec(), subtype: 2u64, key: vec![] };
        let bytes = encode_to_vec(&prop_key);

        assert_eq!(bytes, vec![0x06, 0x70, 0x72, 0x65, 0x66, 0x69, 0x78, 0x02]);
    }

    #[test]
    fn proprietary_key_encodes_prefix_and_key() {
        let prop_key = ProprietaryKey {
            prefix: "prefix".as_bytes().to_vec(),
            subtype: 2u64,
            key: TEST_SUBKEYDATA.to_vec(),
        };
        let bytes = encode_to_vec(&prop_key);
        assert_eq!(
            bytes,
            vec![
                0x06, 0x70, 0x72, 0x65, 0x66, 0x69, 0x78, 0x02, 0x74, 0x65, 0x73, 0x74, 0x5f, 0x6b,
                0x65, 0x79
            ]
        );
    }

    #[test]
    fn proprietary_key_roundtrip() {
        let prop_key = ProprietaryKey {
            prefix: "prefix".as_bytes().to_vec(),
            subtype: 2u64,
            key: TEST_SUBKEYDATA.to_vec(),
        };
        let prop_key_bytes = encode_to_vec(&prop_key);
        let key = Key { type_value: 0xfc, key: prop_key_bytes };
        assert_eq!(core::convert::TryInto::<ProprietaryKey>::try_into(key).unwrap(), prop_key);
    }

    #[test]
    fn proprietary_key_decodes_no_prefix() {
        let bytes: Vec<u8> =
            vec![0x0b, 0xfc, 0x00, 0x02, 0x74, 0x65, 0x73, 0x74, 0x5f, 0x6b, 0x65, 0x79];
        let prop_key =
            ProprietaryKey { prefix: vec![], subtype: 2u64, key: TEST_SUBKEYDATA.to_vec() };
        let decoded_key = decode_from_slice::<Key>(&bytes).unwrap();
        assert_eq!(
            core::convert::TryInto::<ProprietaryKey>::try_into(decoded_key).unwrap(),
            prop_key
        );
    }

    #[test]
    fn proprietary_key_decodes_no_key() {
        let bytes: Vec<u8> = vec![0x09, 0xfc, 0x06, 0x70, 0x72, 0x65, 0x66, 0x69, 0x78, 0x02];
        let prop_key =
            ProprietaryKey { prefix: "prefix".as_bytes().to_vec(), subtype: 2u64, key: vec![] };
        let decoded_key = decode_from_slice::<Key>(&bytes).unwrap();
        assert_eq!(
            core::convert::TryInto::<ProprietaryKey>::try_into(decoded_key).unwrap(),
            prop_key
        );
    }

    #[test]
    fn proprietary_key_decodes_prefix_and_key() {
        let bytes: Vec<u8> = vec![
            0x11, 0xfc, 0x06, 0x70, 0x72, 0x65, 0x66, 0x69, 0x78, 0x02, 0x74, 0x65, 0x73, 0x74,
            0x5f, 0x6b, 0x65, 0x79,
        ];
        let prop_key = ProprietaryKey {
            prefix: "prefix".as_bytes().to_vec(),
            subtype: 2u64,
            key: TEST_SUBKEYDATA.to_vec(),
        };
        let decoded_key = decode_from_slice::<Key>(&bytes).unwrap();
        assert_eq!(
            core::convert::TryInto::<ProprietaryKey>::try_into(decoded_key).unwrap(),
            prop_key
        );
    }

    #[test]
    fn unknown_key_trait_accessors() {
        use crate::map::global::GlobalUnknownKey;
        use crate::map::input::InputUnknownKey;
        use crate::map::output::OutputUnknownKey;

        let key = Key { type_value: 0xF00D, key: vec![0xde, 0xad, 0xbe, 0xef] };
        let ik = InputUnknownKey::new(key.clone()).unwrap();
        let ok = OutputUnknownKey::new(key.clone()).unwrap();
        let gk = GlobalUnknownKey::new(key).unwrap();

        for uk in &[ik.type_value(), ok.type_value(), gk.type_value()] {
            assert_eq!(*uk, 0xF00D);
        }
        for uk in &[ik.key_data(), ok.key_data(), gk.key_data()] {
            assert_eq!(*uk, &[0xde, 0xad, 0xbe, 0xef][..]);
        }
    }

    #[test]
    fn unknown_as_ref_returns_inner_bytes() {
        let val = Unknown(vec![0x01, 0x02, 0x03]);
        assert_eq!(val.as_ref(), &[0x01, 0x02, 0x03][..]);
    }

    #[test]
    fn proprietary_as_ref_returns_inner_bytes() {
        let val = Proprietary(vec![0xaa, 0xbb]);
        assert_eq!(val.as_ref(), &[0xaa, 0xbb][..]);
    }
}
