# Changelog

## [Unreleased]

- **BREAKING**: wrap `Preimage`, `Proprietary`, and `Unknown` byte buffers in
  domain specific newtypes for cleaner hex encoding definitions.

- **BREAKING**: PSBTv0 no longer carries the BIP-375 fields. The v0 encoder
  drops them and `PsbtV0::degraded` counts them. With `silent-payments` the v0
  decoder rejects them with `KeyDecodeError::ExcludedKey`.

## [0.5.1] - 2026-12-17

- `Signer::signing_set` no longer treats an authenticated P2TR input as
  fee-inflation protection for ECDSA or ANYONECANPAY signatures: an alternative
  spending path may let the transaction omit that Taproot signature entirely,
  so its all-amount commitment never constrains the released signatures.
  Protection now requires every input in the signing set to be P2TR with a
  non-ANYONECANPAY sighash, or every input to carry a `non_witness_utxo`. Some
  previously accepted sets that are provably harmless (a PSBT with a single
  witness-only ECDSA input, whose claim every releasable signature binds) are
  rejected too to keep the rule uniform; for those cases, supply the missing
  `non_witness_utxo` or use `signing_set_unchecked` with out-of-band
  attestation.
- Add `SigningSet::sign_with_rng` for caller-provided Schnorr auxiliary randomness
  with the `rand` feature, including in `no_std` builds.

## [0.5.0] - 2026-12-15

- **BREAKING**: Bound binary serde request for `DleqProof` to exactly 64 bytes,
  avoiding over-allocation from untrusted input. Changes the non-human-readable
  serde wire representation, so data serialized with earlier versions does not
  round-trip.
- **BREAKING**: `Finalizer` now fails with `FinalizeError::SignatureSighashType`
  when a signature embedded in an input's finalized scriptSig or witness
  carries a sighash type that does not match the input's `PSBT_IN_SIGHASH_TYPE`
  or, with no declared type, the sighash types that commit to all outputs
  (`SIGHASH_ALL` for ECDSA, `SIGHASH_DEFAULT` or `SIGHASH_ALL` for taproot).
- **BREAKING**: `Extractor` now authenticates witness-only UTXO amounts
  against the final signature when using `extract_tx_with_fee_limit`
  (gated on the `miniscript` feature). An attacker who strips
  `non_witness_utxo` and lowers `witness_utxo.value` can no longer
  bypass the fee cap; the signature commits to the real amount, so the
  forgery fails with `FundingUtxoError::AmountMismatch`. Inputs whose
  scripts contain no signature checks (e.g. `OP_TRUE`) are rejected with
  `FundingUtxoError::NoVerifiableSignature`. For callers who trust their witness
  amounts, `extract_tx_with_fee_limit_unchecked` is always available. Rename
  `ResolvedPsbt::fee` to `fee_unchecked` to make explicit that it trusts the
  witness UTXO amounts without cryptographic verification.
- **BREAKING**: Remove unused types `SigningKeys` and `SigningErrors`.
- **BREAKING**: Un-expose `OutputType` from the package's API.
- **BREAKING**: `Signer::new` and `Updater::signer` now return a
  `Result`: they reject PSBTs with outputs missing the script pubkey
  (`SignError::MissingOutputScript`).
- Fix fee-inflation gap by requiring P2TR inputs to still supply a full
  `non_witness_utxo`.
- Fail `combine` when output's `sp_v0_info` fields differ.
- Reject PSBT_GLOBAL_XPUB whose depth differs from the child's depth specified
  in the key source derivation's path. Targets PSBTv2 as well as PSBTv0.
- Security: `Signer` now verifies that a private key returned by `GetKey`
  actually derives to the public key of the
  `bip32_derivations`/`tap_key_origins` entry it was resolved for. Mismatched
  entries are skipped. If there's no valid key to sign, `sign` is going to
  return `SignError::NotSigned` as always.
- Decoder for silent-payment global and input fields now enforces that ECDH
  shares and DLEQ proofs must be keyed by the same set of scan keys. Any
  difference between the scan key sets fails with
  `GlobalDecodeError::SpFieldMismatch` or `InputDecodeError::SpFieldMismatch`.
- Fix v0 output encoder silently dropping `PSBT_OUT_REDEEM_SCRIPT`.
- `Extractor::new` now fails with `ExtractError::MissingOutputScript` on the
  first output with a zero length script pubkey.
- `Finalizer::new` now fails with `FinalizeError::MissingOutputScript` on the
  first output with a zero length script pubkey.
- Patched memory exhaustion attack vector in `DleqProof` serde deserializer by
  limiting the allowed input size.
- `Constructor` rejects new inputs which changes the resolved locktime of a
  PSBT which already has signatures.
- Fix `witness_size` to account for per-item compact size prefixes, preventing
  incorrect taproot witness ranking in pathological cases.

## [0.4.0] - 2026-12-04

The 0.4.0 release is a near-complete rewrite of the crate. The role-based
v2 API is now the primary interface, the v0 module has been reduced to
serialization-only, and the old serialization module is replaced by the new
sans-I/O encoding.

The MSRV remains at 1.74.0, but the main `bitcoin` and `miniscript` dependencies
have been upgraded. `bitcoin` went from `0.32.8` to `0.32.102` and enabled the
new `encoding` feature. `miniscript` went from `12.3.5` to `13.2.0`.

### V2 Roles are the Primary API

The `Psbt` type at the crate root is now a v2 PSBT. The v0 module is private and
reduced to codec-only: deserialize v0 bytes with `PsbtV0Decoder`, manipulate as
v2, and serialize back to v0 with `PsbtV0Encoder` (with a `Degraded` marker for
the lossy v2 to v0 direction). See the [deprecation ADR] for rationale.

The roles are now the primary interface to build a PSBT. There are five
always-available roles: `Creator` starts a blank PSBT, `Constructor` fills
in the inputs and outputs, `Updater` can changes some data in the inputs and
outputs, `Signer` produces and adds signatures (see the [signer ADR]), and
`Extractor` pulls out the final signed transaction. A sixth role, `Finalizer`,
completes the signature data into final scripts and is available under the
`miniscript` feature.

[deprecation ADR]: docs/adr/0001_deprecate_v0_api.md
[signer ADR]: docs/adr/0002_signer_design.md

### Encoding

A new sans-I/O, `no_std` compatible encoding system replaces the
old serialization via the `bitcoin_consensus_encoding` crate. The
`PsbtEncode`/`PsbtDecode` traits produce and consume the canonical PSBT wire
format.

`Psbt` exposes inherent convenience methods, `deserialize(bytes)` and
`serialize()`, for the common cases. For callers who need to drive I/O
themselves (synchronous, asynchronous, or embedded) the `PsbtV2Decoder`
and `PsbtV2Encoder` types implement the `bitcoin_consensus_encoding` sans-I/O
`Decoder`/`Encoder` interfaces.

## [0.3.0] - 2026-03-24

The 0.3.0 version is the last major release for `bitcoin v0.32.x`. Only security patches will be added to the v0.3.x branch.

- Bump MSRV to Rust `v1.74.0`.
- Upgrade dependencies and copied implementations.
  - `bitcoin v0.32.8`
  - `miniscript v12.3.5`
- Simplify feature flags.
  - Consolidate miniscript into a single `miniscript` feature
  - Rename `rand-std` to `rand`
  - Remove the `no-std` feature (use `default-features = false` instead).
- Add `silent-payments` feature.

## [0.2.0] - 2024-08-22

- Bump MSRV to Rust `v1.63.0` [#27](https://github.com/tcharding/rust-psbt/pull/27)
- Upgrade dependencies [#26](https://github.com/tcharding/rust-psbt/pull/26)
   - `bitcoin v0.32.0`
   - `miniscript 12.2.0`

## [0.1.1] - 2024-02-08

Add various combinations of the three bips as keywords.

## [0.1.0] - 2024-02-08

The initial non-beta release!

Includes some fixes required to enable porting `bdk` to use the `v0` module.

## [0.1.0-beta.1] - 2024-02-08

- Re-import all the PSBT v0 code from `rust-bitcoin` and `rust-miniscript`[#23](https://github.com/tcharding/rust-psbt/pull/23)
- Add initial basic integration testing against Bitcoin Core [#21](https://github.com/tcharding/rust-psbt/pull/21)
  and [#22](https://github.com/tcharding/rust-psbt/pull/22)

## [0.1.0-beta.0] - 2024-02-02

The initial beta release. The aim of this release is to make the new PSBT v2 API available for beta
testing. Currently we expose the v0 API pretty much as it is in `rust-bitcoin` and `rust-miniscript`.

Enjoy!

[Unreleased]: https://github.com/rust-bitcoin/rust-psbt/compare/psbt-v2-0.5.1...HEAD
[0.5.1]: https://github.com/rust-bitcoin/rust-psbt/compare/psbt-v2-0.5.0...psbt-v2-0.5.1
[0.5.0]: https://github.com/rust-bitcoin/rust-psbt/compare/psbt-v2-0.4.0...psbt-v2-0.5.0
[0.4.0]: https://github.com/rust-bitcoin/rust-psbt/compare/psbt-v2-0.3.0...psbt-v2-0.4.0
[0.3.0]: https://github.com/rust-bitcoin/rust-psbt/compare/psbt-v2-0.2.0...psbt-v2-0.3.0
[0.2.0]: https://github.com/rust-bitcoin/rust-psbt/compare/psbt-v2-0.1.1...psbt-v2-0.2.0
[0.1.1]: https://github.com/rust-bitcoin/rust-psbt/compare/psbt-v2-0.1.0...psbt-v2-0.1.1
[0.1.0]: https://github.com/rust-bitcoin/rust-psbt/compare/0.1.0-beta.1...psbt-v2-0.1.0
[0.1.0-beta.1]: https://github.com/rust-bitcoin/rust-psbt/compare/0.1.0-beta.0...0.1.0-beta.1
[0.1.0-beta.0]: https://github.com/rust-bitcoin/rust-psbt/releases/tag/0.1.0-beta.0
