// SPDX-License-Identifier: CC0-1.0

//! A validated map from hash to preimage.
//!
//! Preimage key-value pairs encode the invariant that the value must hash to
//! the key. `PreimageMap<H>` enforces this on insertion so that every code path
//! (binary deserialization, serde, combine, direct construction) goes through a
//! single validation point.
//!
//! PSBT preimage maps carry the data needed to satisfy hash-locked script
//! fragments; the key is the hash and the value must be the preimage that
//! produced it. This invariant is not enforced by the wire format and Bitcoin
//! Core defers validation to finalization time. But this library may never reach a
//! finalizer because when the `miniscript` feature is disabled it acts as a pure
//! data relay.

use alloc::collections::btree_map::{self, BTreeMap};
use core::fmt;
use core::ops::Deref;

use bitcoin::hashes::Hash as BitcoinHash;

use super::Preimage;
#[cfg(feature = "serde")]
use crate::serde;

/// Error returned when a preimage does not hash to the expected value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreimageMismatchError {
    /// The expected hash (the map key).
    pub expected: alloc::string::String,
    /// The actual hash of the supplied preimage.
    pub actual: alloc::string::String,
}

#[cfg(feature = "std")]
impl std::error::Error for PreimageMismatchError {}

impl fmt::Display for PreimageMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "preimage mismatch: expected hash {}, got {}", self.expected, self.actual,)
    }
}

/// A `BTreeMap<H, Preimage>` that validates `H::hash(value) == key` on every insertion.
#[derive(Clone, PartialEq, Eq)]
pub struct PreimageMap<H: BitcoinHash> {
    /// The underlying map.
    inner: BTreeMap<H, Preimage>,
}

impl<H: BitcoinHash + core::hash::Hash> core::hash::Hash for PreimageMap<H> {
    fn hash<Hasher: core::hash::Hasher>(&self, state: &mut Hasher) { self.inner.hash(state); }
}

impl<H: BitcoinHash> PreimageMap<H> {
    /// An empty validated preimage map.
    pub fn new() -> Self { Self { inner: BTreeMap::new() } }

    /// Inserts a preimage under `hash`, validating that `H::hash(&preimage) == hash`.
    ///
    /// Returns the previous value if one existed, or `Ok(None)` on success.
    pub fn insert(
        &mut self,
        hash: H,
        preimage: Preimage,
    ) -> Result<Option<Preimage>, PreimageMismatchError> {
        let actual = <H as BitcoinHash>::hash(&preimage);
        if actual != hash {
            return Err(PreimageMismatchError {
                expected: alloc::format!("{:x}", hash),
                actual: alloc::format!("{:x}", actual),
            });
        }
        Ok(self.inner.insert(hash, preimage))
    }
}

impl<H: BitcoinHash> Deref for PreimageMap<H> {
    type Target = BTreeMap<H, Preimage>;
    fn deref(&self) -> &Self::Target { &self.inner }
}

impl<H: BitcoinHash> IntoIterator for PreimageMap<H> {
    type Item = (H, Preimage);
    type IntoIter = btree_map::IntoIter<H, Preimage>;
    fn into_iter(self) -> Self::IntoIter { self.inner.into_iter() }
}

impl<'a, H: BitcoinHash> IntoIterator for &'a PreimageMap<H> {
    type Item = (&'a H, &'a Preimage);
    type IntoIter = btree_map::Iter<'a, H, Preimage>;
    fn into_iter(self) -> Self::IntoIter { self.inner.iter() }
}

impl<H: BitcoinHash> Default for PreimageMap<H> {
    fn default() -> Self { Self::new() }
}

impl<H: BitcoinHash + fmt::Debug> fmt::Debug for PreimageMap<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.inner.fmt(f) }
}

#[cfg(feature = "serde")]
impl<H: BitcoinHash + serde::Serialize + 'static> serde::Serialize for PreimageMap<H> {
    /// Serializes as inner delegating to psbt btreemap as sequence.
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use super::serde::btreemap_as_seq;
        btreemap_as_seq::serialize(&self.inner, s)
    }
}

#[cfg(feature = "serde")]
impl<'de, H> serde::Deserialize<'de> for PreimageMap<H>
where
    H: BitcoinHash + serde::Deserialize<'de> + Eq + Ord + Clone,
{
    /// Deserializes and validates that each preimage hashes to its key.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use super::serde::btreemap_as_seq;

        let map: BTreeMap<H, Preimage> = btreemap_as_seq::deserialize(deserializer)?;
        let mut pm = Self::new();
        for (hash, preimage) in map {
            pm.insert(hash, preimage).map_err(serde::de::Error::custom)?;
        }
        Ok(pm)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::sha256;

    use super::*;

    #[test]
    fn insert_valid_preimage() {
        let mut map = PreimageMap::<sha256::Hash>::new();
        let preimage = b"hello world";
        let hash = sha256::Hash::hash(preimage);
        assert!(map.insert(hash, Preimage(preimage.to_vec())).is_ok());
        assert_eq!(map.get(&hash).unwrap().as_ref(), preimage);
    }

    #[test]
    fn insert_mismatched_preimage() {
        let mut map = PreimageMap::<sha256::Hash>::new();
        let hash = sha256::Hash::hash(b"real preimage");
        let result = map.insert(hash, Preimage(b"wrong preimage".to_vec()));
        assert!(result.is_err());
    }

    #[test]
    fn debug_format_includes_entry() {
        let mut map = PreimageMap::<sha256::Hash>::new();
        let preimage = b"test";
        let hash = sha256::Hash::hash(preimage);
        map.insert(hash, Preimage(preimage.to_vec())).unwrap();
        let debug = alloc::format!("{:?}", map);
        assert!(debug.contains("[116, 101, 115, 116]"));
    }

    #[test]
    fn borrowed_into_iter_yields_entries() {
        let mut map = PreimageMap::<sha256::Hash>::new();
        let preimage = b"hello";
        let hash = sha256::Hash::hash(preimage);
        map.insert(hash, Preimage(preimage.to_vec())).unwrap();

        let mut found = false;
        for (h, p) in &map {
            if *h == hash && p.as_ref() == preimage {
                found = true;
            }
        }
        assert!(found);
    }

    #[test]
    fn hash_differs_when_content_differs() {
        use core::hash::Hasher;
        use std::collections::hash_map::DefaultHasher;

        let mut a = PreimageMap::<sha256::Hash>::new();
        a.insert(sha256::Hash::hash(b"x"), Preimage(b"x".to_vec())).unwrap();

        let mut b = PreimageMap::<sha256::Hash>::new();
        b.insert(sha256::Hash::hash(b"y"), Preimage(b"y".to_vec())).unwrap();

        let mut h = DefaultHasher::new();
        core::hash::Hash::hash(&a, &mut h);
        let hash_a = h.finish();

        let mut h = DefaultHasher::new();
        core::hash::Hash::hash(&b, &mut h);
        let hash_b = h.finish();

        assert_ne!(hash_a, hash_b);
    }
}
