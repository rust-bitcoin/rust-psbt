// SPDX-License-Identifier: CC0-1.0

//! BIP-370 roles.

mod constructor;
mod creator;
mod extractor;
#[cfg(feature = "miniscript")]
mod finalizer;
mod signer;
mod updater;

pub use constructor::{
    Closed, ConstructError, Constructor, InputsOnlyModifiable, Mod, Modifiable,
    OutputsOnlyModifiable,
};
pub use creator::Creator;
pub use extractor::{ExtractError, Extractor};
#[cfg(feature = "miniscript")]
pub use finalizer::{FinalizableInput, FinalizeError, FinalizedPsbt, Finalizer, InputError};
pub use signer::{
    GetKey, GetKeyError, Grind, InputSigs, KeyRequest, Signer, SigningErrors, SigningKeys,
    SigningSet, TapKeyMaterial, TypedSigs,
};
pub use updater::{InputPatch, OutputPatch, Updater, UpdaterPatch};
