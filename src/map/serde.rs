// SPDX-License-Identifier: CC0-1.0

//! Serde helpers for PSBT map types.
//!
//! Helpers favor safety over user readability. All deserializers reject
//! duplicate keys, matching the protocol decoders. Helpers always serialize
//! key-value pairs as sequences because some formats (JSON) require string map
//! keys and many PSBT types use non-string keys.
//!
//! Use [`btreemap_as_seq_byte_values`] when values are `Vec<u8>` so that bytes
//! are hex-encoded in human-readable output; use [`btreemap_as_seq`] for all
//! other value types.

use crate::serde;

/// Newtype that serializes a byte slice as a hex string.
pub(crate) struct SerializeBytesAsHex<'a>(pub(crate) &'a [u8]);

impl serde::Serialize for SerializeBytesAsHex<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use bitcoin::hex::DisplayHex;

        serializer.collect_str(&format_args!("{:x}", self.0.as_hex()))
    }
}

pub mod btreemap_as_seq {
    //! Serializes `BTreeMap<K, V>` as a sequence of key-value pairs.
    use alloc::collections::BTreeMap;

    /// Serde `serialize_with` entry point.
    pub fn serialize<S, T, U>(v: &BTreeMap<T, U>, s: S) -> Result<S::Ok, S::Error>
    where
        S: crate::serde::Serializer,
        T: crate::serde::Serialize + core::hash::Hash + Eq + Ord,
        U: crate::serde::Serialize,
    {
        use crate::serde::ser::SerializeSeq;

        let mut seq = s.serialize_seq(Some(v.len()))?;
        for pair in v.iter() {
            seq.serialize_element(&pair)?;
        }
        seq.end()
    }

    /// Serde `deserialize_with` entry point.
    pub fn deserialize<'de, D, T, U>(d: D) -> Result<BTreeMap<T, U>, D::Error>
    where
        D: crate::serde::Deserializer<'de>,
        T: crate::serde::Deserialize<'de> + core::hash::Hash + Eq + Ord,
        U: crate::serde::Deserialize<'de>,
    {
        use core::marker::PhantomData;

        struct Visitor<T, U>(PhantomData<(T, U)>);
        impl<'de, T, U> crate::serde::de::Visitor<'de> for Visitor<T, U>
        where
            T: crate::serde::Deserialize<'de> + core::hash::Hash + Eq + Ord,
            U: crate::serde::Deserialize<'de>,
        {
            type Value = BTreeMap<T, U>;

            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                write!(f, "a sequence of pairs")
            }

            fn visit_seq<A: crate::serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Self::Value, A::Error> {
                let mut ret = BTreeMap::new();
                while let Some((key, value)) = a.next_element()? {
                    if ret.insert(key, value).is_some() {
                        return Err(crate::serde::de::Error::custom("duplicate key"));
                    }
                }
                Ok(ret)
            }
        }

        d.deserialize_seq(Visitor(PhantomData))
    }
}

pub mod btreemap_as_seq_byte_values {
    //! Serializes `BTreeMap<K, Vec<u8>>` as a sequence of key-value pairs
    //! with byte values hex-encoded for human-readable formats.
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    /// A custom key-value pair type that deserializes the bytes via `hex_bytes`.
    #[derive(Debug, Deserialize)]
    struct OwnedPair<T>(
        T,
        #[serde(deserialize_with = "crate::map::serde::hex_bytes::deserialize")] Vec<u8>,
    );

    /// A custom key-value pair type that serializes the bytes via `hex_bytes`.
    #[derive(Debug, Serialize)]
    struct BorrowedPair<'a, T: 'static>(
        &'a T,
        #[serde(serialize_with = "crate::map::serde::hex_bytes::serialize")] &'a [u8],
    );

    /// Serde `serialize_with` entry point.
    pub fn serialize<S, T>(v: &BTreeMap<T, Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
    where
        S: crate::serde::Serializer,
        T: crate::serde::Serialize + core::hash::Hash + Eq + Ord + 'static,
    {
        use crate::serde::ser::SerializeSeq;

        let mut seq = s.serialize_seq(Some(v.len()))?;
        for (key, value) in v.iter() {
            seq.serialize_element(&BorrowedPair(key, value))?;
        }
        seq.end()
    }

    /// Serde `deserialize_with` entry point.
    pub fn deserialize<'de, D, T>(d: D) -> Result<BTreeMap<T, Vec<u8>>, D::Error>
    where
        D: crate::serde::Deserializer<'de>,
        T: crate::serde::Deserialize<'de> + core::hash::Hash + Eq + Ord,
    {
        use core::marker::PhantomData;

        struct Visitor<T>(PhantomData<T>);
        impl<'de, T> crate::serde::de::Visitor<'de> for Visitor<T>
        where
            T: crate::serde::Deserialize<'de> + core::hash::Hash + Eq + Ord,
        {
            type Value = BTreeMap<T, Vec<u8>>;

            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                write!(f, "a sequence of pairs")
            }

            fn visit_seq<A: crate::serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<Self::Value, A::Error> {
                let mut ret = BTreeMap::new();
                while let Option::Some(OwnedPair(key, value)) = a.next_element()? {
                    if ret.insert(key, value).is_some() {
                        return Err(crate::serde::de::Error::custom("duplicate key"));
                    }
                }
                Ok(ret)
            }
        }

        d.deserialize_seq(Visitor(PhantomData))
    }
}

pub mod hex_bytes {
    //! Module for serialization of byte arrays as hex strings.
    use bitcoin::hex::FromHex;

    /// Serde `serialize_with` entry point.
    pub fn serialize<T, S>(bytes: &T, s: S) -> Result<S::Ok, S::Error>
    where
        T: crate::serde::Serialize + AsRef<[u8]>,
        S: crate::serde::Serializer,
    {
        // Binary formats already represent bytes natively; only
        // human-readable formats need hex encoding.
        if !s.is_human_readable() {
            crate::serde::Serialize::serialize(bytes, s)
        } else {
            crate::serde::Serialize::serialize(&super::SerializeBytesAsHex(bytes.as_ref()), s)
        }
    }

    /// Serde `deserialize_with` entry point.
    pub fn deserialize<'de, D, B>(d: D) -> Result<B, D::Error>
    where
        D: crate::serde::Deserializer<'de>,
        B: crate::serde::Deserialize<'de> + FromHex,
    {
        struct Visitor<B>(core::marker::PhantomData<B>);

        impl<B: FromHex> crate::serde::de::Visitor<'_> for Visitor<B> {
            type Value = B;

            fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
                formatter.write_str("an ASCII hex string")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: crate::serde::de::Error,
            {
                if let Ok(hex) = core::str::from_utf8(v) {
                    FromHex::from_hex(hex).map_err(E::custom)
                } else {
                    Err(E::invalid_value(crate::serde::de::Unexpected::Bytes(v), &self))
                }
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: crate::serde::de::Error,
            {
                FromHex::from_hex(v).map_err(E::custom)
            }
        }

        // Binary formats carry raw bytes, human-readable (JSON) carries a hex string.
        if !d.is_human_readable() {
            crate::serde::Deserialize::deserialize(d)
        } else {
            d.deserialize_str(Visitor(core::marker::PhantomData))
        }
    }
}

#[cfg(all(test, feature = "serde"))]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;

    /// Routes serialize and deserialize through `btreemap_as_seq_byte_values`.
    #[derive(Debug, Clone, PartialEq, Eq, crate::serde::Serialize, crate::serde::Deserialize)]
    struct ByteMap(#[serde(with = "super::btreemap_as_seq_byte_values")] BTreeMap<String, Vec<u8>>);

    /// Routes serialize and deserialize through `btreemap_as_seq`.
    #[derive(Debug, Clone, PartialEq, Eq, crate::serde::Serialize, crate::serde::Deserialize)]
    struct SeqMap(#[serde(with = "super::btreemap_as_seq")] BTreeMap<String, u32>);

    #[test]
    fn btreemap_as_seq_deserialize_from_seq_json() {
        let json = r#"[["aa", 1], ["bb", 2]]"#;
        let SeqMap(map) = serde_json::from_str(json).unwrap();
        assert_eq!(map.get("aa"), Some(&1));
        assert_eq!(map.get("bb"), Some(&2));
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn btreemap_as_seq_rejects_duplicate_keys() {
        let json = r#"[["aa", 1], ["aa", 2]]"#;
        let err = serde_json::from_str::<SeqMap>(json).unwrap_err();
        assert!(err.to_string().contains("duplicate key"));
    }

    #[test]
    fn btreemap_as_seq_expecting_on_type_error() {
        for bad_json in [r#""not a seq""#, "42", "true"] {
            let err = serde_json::from_str::<SeqMap>(bad_json).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("a sequence of pairs"), "input {bad_json:?} gave: {msg}",);
        }
    }

    #[test]
    fn btreemap_as_seq_json_round_trip() {
        let map: BTreeMap<String, u32> = [("a".into(), 1), ("b".into(), 2)].into();
        let original = SeqMap(map.clone());

        let json = serde_json::to_string(&original).unwrap();
        let SeqMap(decoded) = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, map);
    }

    #[test]
    fn btreemap_as_seq_binary_round_trip() {
        let map: BTreeMap<String, u32> = [("a".into(), 1), ("b".into(), 2)].into();
        let original = SeqMap(map.clone());

        let bytes = postcard::to_allocvec(&original).unwrap();
        let SeqMap(decoded) = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, map);
    }

    #[test]
    fn btreemap_as_seq_byte_values_deserialize() {
        let json = r#"[["aa", "bb"], ["cc", "dd"]]"#;
        let ByteMap(map) = serde_json::from_str(json).unwrap();
        assert_eq!(map.get("aa").unwrap(), b"\xbb");
        assert_eq!(map.get("cc").unwrap(), b"\xdd");
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn btreemap_as_seq_byte_values_rejects_duplicate_keys() {
        let json = r#"[["aa", "bb"], ["aa", "cc"]]"#;
        let err = serde_json::from_str::<ByteMap>(json).unwrap_err();
        assert!(err.to_string().contains("duplicate key"));
    }

    #[test]
    fn btreemap_as_seq_byte_values_expecting_on_type_error() {
        for bad_json in [r#""not a seq""#, "42", "true"] {
            let err = serde_json::from_str::<ByteMap>(bad_json).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("a sequence of pairs"), "input {bad_json:?} gave: {msg}",);
        }
    }

    #[test]
    fn btreemap_as_seq_byte_values_json_round_trip() {
        let map: BTreeMap<String, Vec<u8>> =
            [("a".into(), b"\xbb".to_vec()), ("b".into(), b"\xdd".to_vec())].into();
        let original = ByteMap(map.clone());

        let json = serde_json::to_string(&original).unwrap();
        let ByteMap(decoded) = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, map);
    }

    #[test]
    fn btreemap_as_seq_byte_values_binary_round_trip() {
        let map: BTreeMap<String, Vec<u8>> =
            [("a".into(), b"\xbb".to_vec()), ("b".into(), b"\xdd".to_vec())].into();
        let original = ByteMap(map.clone());

        let bytes = postcard::to_allocvec(&original).unwrap();
        let ByteMap(decoded) = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, map);
    }
}
