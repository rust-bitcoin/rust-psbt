# rust-bitcoin Ports

The `rust-psbt` package was originally spun out of the `bitcoin` module of `rust-bitcoin`. The rust-psbt
code was from the `0.32.x` branch though, while the `master` branch had quite a few fixes. We can fold
these ports into the code here once we upgrade the `bitcoin` dependency beyond `0.32.x` (or start to
get some of the new crates being spun out).

> **Note:** The 0.4.0 release was a near-complete rewrite of the crate (new sans-I/O encoding,
> redesigned roles, v0 reduced to serialization-only). Most of the PRs below applied to the
> old PSBT module structure in `rust-bitcoin` and are no longer directly portable to the
> rewritten codebase. The remaining actionable items are PSBT feature gaps.

| Status      | Meaning |
|:------------|:--------|
| `No action` | Nothing to do, internal change requiring no code changes here. |
| `Forced`    | Breaking API change in a bitcoin sub-crate that will require code updates when upgrading (usually past `0.32.x`). |
| `Planned`   | Feature gap that will be addressed as part of a planned initiative. |
| `Open`      | Design question that hasn't been settled yet. |

| Pull Request                                                    | Merge Hash | Dependency   | Status      | Notes |
|:----------------------------------------------------------------|:-----------|:-------------|:------------|:------|
| [#4200](https://github.com/rust-bitcoin/rust-bitcoin/pull/4200) | 6620a298   | `ArrayExt`   | No action   | touched old psbt/serialize.rs (KeySource decoding) but that code was replaced in 0.4.0 rewrite |
| [#4250](https://github.com/rust-bitcoin/rust-bitcoin/pull/4250) | 5f4075a0   | `hex`        | No action   | touched psbt/mod.rs tests (hex!() to hex!().as_slice()); rust-psbt has its own test suite |
| [#5467](https://github.com/rust-bitcoin/rust-bitcoin/pull/5467) | 490a209e   | `bitcoin`    | No action   | rust-psbt has its own PSBT types and fuzz Arbitrary impls |
| [#4788](https://github.com/rust-bitcoin/rust-bitcoin/pull/4788) | 60cce6de   | `bitcoin`    | Forced      | Transaction field pluralization (8 PSBT files) |
| [#4440](https://github.com/rust-bitcoin/rust-bitcoin/pull/4440) | 5e0b86d2   | `secp256k1`  | **Planned** | MUSIG2 participant pubkeys will be included with BIP-373 support |
| [#3164](https://github.com/rust-bitcoin/rust-bitcoin/pull/3164) | c061d936   | `bitcoin`    | Forced      | ScriptBuf extension traits (4 PSBT files) |
| [#3155](https://github.com/rust-bitcoin/rust-bitcoin/pull/3155) | 3119ade3   | `bitcoin`    | Forced      | Script extension trait (3 PSBT files) |
| [#2878](https://github.com/rust-bitcoin/rust-bitcoin/pull/2878) | 0554c282   | `bitcoin`    | No action   | ChildNumber constants (5 PSBT files, addition only, non-breaking) |
| [#2868](https://github.com/rust-bitcoin/rust-bitcoin/pull/2868) | 4defdb08   | `bitcoin`    | Forced      | pass keys by value (4 PSBT files) |
| [#2852](https://github.com/rust-bitcoin/rust-bitcoin/pull/2852) | 72ce271b   | `hashes`     | Forced      | inherent hash functions |
| [#2794](https://github.com/rust-bitcoin/rust-bitcoin/pull/2794) | de7da692   | `bitcoin`    | No action   | script size enforcement in Address (1 PSBT file, test-only change) |
| [#2585](https://github.com/rust-bitcoin/rust-bitcoin/pull/2585) | 65a5dfcd   | `bitcoin`    | No action   | touched old psbt/serialize.rs (to_bytes() -> to_byte_array()); replaced in 0.4.0 rewrite |
| [#4616](https://github.com/rust-bitcoin/rust-bitcoin/pull/4616) | 1fee0755   | `units`      | No action   | changed from_sat_per_vb_u32 -> from_sat_per_vb; Extractor uses from_sat_per_kwu, not this API |
| [#4623](https://github.com/rust-bitcoin/rust-bitcoin/pull/4623) | d84745fd   | `bitcoin`    | Forced      | Xpriv/Xpub ergonomics (5 PSBT files) |
| [#3354](https://github.com/rust-bitcoin/rust-bitcoin/pull/3354) | da462d67   | `bitcoin`    | No action   | touched 4 psbt files; added #[deprecated_in_future] annotations only |
| [#3544](https://github.com/rust-bitcoin/rust-bitcoin/pull/3544) | 4c8347a7   | `bitcoin`    | Forced      | to_vec convention (3 PSBT files) |
| [#6049](https://github.com/rust-bitcoin/rust-bitcoin/pull/6049) | 0aadf9b6   | `bitcoin`    | No action   | touched old psbt/serialize.rs (write_into -> write_all); replaced in 0.4.0 rewrite |
| [#5881](https://github.com/rust-bitcoin/rust-bitcoin/pull/5881) | d41a5b26   | `bitcoin`    | Forced      | PrivateKey::public_key rename (1 PSBT file) |
| [#5879](https://github.com/rust-bitcoin/rust-bitcoin/pull/5879) | 253a8226   | `bitcoin`    | Forced      | public key type renames (4 PSBT files) |
| [#5797](https://github.com/rust-bitcoin/rust-bitcoin/pull/5797) | e9e6b1cb   | `bitcoin`    | No action   | WifKey addition (2 PSBT files, addition not breakage; rust-psbt does not use WIF) |
| [#5740](https://github.com/rust-bitcoin/rust-bitcoin/pull/5740) | d1e96004   | `bitcoin`    | Forced      | PrivateKey -> Keypair conversion (3 PSBT files) |
| [#5736](https://github.com/rust-bitcoin/rust-bitcoin/pull/5736) | c6d06a10   | `bitcoin`    | Forced      | remove key inner accessors (2 PSBT files) |
| [#5735](https://github.com/rust-bitcoin/rust-bitcoin/pull/5735) | 83567026   | `bitcoin`    | Forced      | ECDSA signing for PrivateKey (1 PSBT file) |
| [#5710](https://github.com/rust-bitcoin/rust-bitcoin/pull/5710) | 70f13c88   | `bitcoin`    | Forced      | hex error API (1 PSBT file) |
| [#5680](https://github.com/rust-bitcoin/rust-bitcoin/pull/5680) | c54898c0   | `bitcoin`    | No action   | touched old psbt/map/input.rs and psbt/serialize.rs; import/error match arm changes, replaced in 0.4.0 rewrite |
| [#5657](https://github.com/rust-bitcoin/rust-bitcoin/pull/5657) | 144d27fc   | `bitcoin`    | No action   | touched old psbt/mod.rs and psbt/serialize.rs; import/feature-flag changes only |
| [#5645](https://github.com/rust-bitcoin/rust-bitcoin/pull/5645) | 6d169a99   | `bitcoin`    | No action   | hex-conservative upgrade, but we don't depend directly on it |
| [#5640](https://github.com/rust-bitcoin/rust-bitcoin/pull/5640) | 29c62f61   | `bitcoin`    | No action   | hex re-export path change (1 PSBT file, Cargo.toml only, non-breaking) |
| [#5634](https://github.com/rust-bitcoin/rust-bitcoin/pull/5634) | d528d072   | `bitcoin`    | Forced      | key type Copy/Drop (3 PSBT files) |
| [#5614](https://github.com/rust-bitcoin/rust-bitcoin/pull/5614) | 98c71489   | `bitcoin`    | Forced      | key encapsulation (3 PSBT files) |
| [#5593](https://github.com/rust-bitcoin/rust-bitcoin/pull/5593) | 6c0d837e   | `bitcoin`    | Forced      | XOnlyPublicKey parity API (4 PSBT files) |
| [#5573](https://github.com/rust-bitcoin/rust-bitcoin/pull/5573) | a05c7ab7   | `bitcoin`    | Forced      | Keypair API (3 PSBT files) |
| [#5374](https://github.com/rust-bitcoin/rust-bitcoin/pull/5374) | db7ea1df   | `bitcoin`    | No action   | old encoding removed; 0.4.0 uses bitcoin_consensus_encoding |
| [#5341](https://github.com/rust-bitcoin/rust-bitcoin/pull/5341) | 2c828ec9   | `bitcoin`    | Forced      | Keypair wrapper (3 PSBT files) |
| [#5249](https://github.com/rust-bitcoin/rust-bitcoin/pull/5249) | 152188ee   | `bitcoin`    | No action   | IO trait dyn compatibility (1 PSBT file; rust-psbt uses bitcoin_consensus_encoding for IO, not bitcoin::io) |
| [#4959](https://github.com/rust-bitcoin/rust-bitcoin/pull/4959) | e0a2240b   | `secp256k1`  | Forced      | secp256k1 0.32.0-beta.1 |
| [#4907](https://github.com/rust-bitcoin/rust-bitcoin/pull/4907) | 82a87c67   | `bitcoin`    | No action   | script tagging (10 PSBT files, addition only, non-breaking) |
| [#4881](https://github.com/rust-bitcoin/rust-bitcoin/pull/4881) | 330e67a9   | `bitcoin`    | No action   | BIP notation standardization (8 PSBT files, doc/comments only) |
| [#4880](https://github.com/rust-bitcoin/rust-bitcoin/pull/4880) | 4591878a   | `bitcoin`    | Forced      | TapSighash From removal (2 PSBT files) |
| [#4787](https://github.com/rust-bitcoin/rust-bitcoin/pull/4787) | fbd68fb9   | `bitcoin`    | Forced      | TxOut::value -> amount (6 PSBT files) |
| [#4538](https://github.com/rust-bitcoin/rust-bitcoin/pull/4538) | 1c079167   | `bitcoin`    | Forced      | FeeRate constructor rename (1 PSBT file) |
| [#4537](https://github.com/rust-bitcoin/rust-bitcoin/pull/4537) | 7ad0b234   | `bitcoin`    | Forced      | FeeRate division API (1 PSBT file) |
| [#4534](https://github.com/rust-bitcoin/rust-bitcoin/pull/4534) | a13ba99c   | `bitcoin`    | Forced      | FeeRate MvB internals (1 PSBT file) |
| [#4512](https://github.com/rust-bitcoin/rust-bitcoin/pull/4512) | 0160ac59   | `bitcoin`    | Forced      | FeeRate Display/FromStr removal (1 PSBT file) |
| [#4496](https://github.com/rust-bitcoin/rust-bitcoin/pull/4496) | ecf4b2bc   | `bitcoin`    | **Open**    | serde feature is currently explicitly for debugging only, not wire/storage compat that these feature is concerned about |
| [#4410](https://github.com/rust-bitcoin/rust-bitcoin/pull/4410) | 7d4b40df   | `bitcoin`    | Forced      | XOnlyPublicKey wrapper (7 PSBT files) |
| [#4387](https://github.com/rust-bitcoin/rust-bitcoin/pull/4387) | ee037042   | `bitcoin`    | Forced      | BIP32 error overhaul: error types change, may ripple through key derivation code (5 PSBT files) |
| [#4373](https://github.com/rust-bitcoin/rust-bitcoin/pull/4373) | 08207530   | `bitcoin`    | Forced      | TweakedKeypair API (2 PSBT files) |
| [#4316](https://github.com/rust-bitcoin/rust-bitcoin/pull/4316) | a9ddac17   | `bitcoin`    | No action   | script hex API changes (4 PSBT files; from_hex -> from_hex_no_length_prefix; rust-psbt does not use this API) |
| [#4256](https://github.com/rust-bitcoin/rust-bitcoin/pull/4256) | e0be90d1   | `bitcoin`    | Forced      | Amount API followup (4 PSBT files) |
| [#4157](https://github.com/rust-bitcoin/rust-bitcoin/pull/4157) | 0ca9fcfd   | `bitcoin`    | Forced      | MAX_MONEY invariant enforcement: Amount construction may now fail (2 PSBT files) |
| [#4154](https://github.com/rust-bitcoin/rust-bitcoin/pull/4154) | 5bc08b1d   | `secp256k1`  | Forced      | secp256k1 0.30.0 |
| [#4085](https://github.com/rust-bitcoin/rust-bitcoin/pull/4085) | 5581c49e   | `bitcoin`    | Forced      | GeneralHash trait removal |
| [#4007](https://github.com/rust-bitcoin/rust-bitcoin/pull/4007) | 987a74cd   | `bitcoin`    | Forced      | NumOpResult monadic type: replaces Option/Result for Amount/FeeRate arithmetic (2 PSBT files) |
| [#3978](https://github.com/rust-bitcoin/rust-bitcoin/pull/3978) | 39e9accb   | `bitcoin`    | Forced      | TxOut::NULL removal (1 PSBT file) |
| [#3859](https://github.com/rust-bitcoin/rust-bitcoin/pull/3859) | 70a87927   | `bitcoin`    | No action   | touched psbt/error.rs and psbt/mod.rs but only removed internals::impl_from_infallible! macro; rust-psbt never used that macro |
| [#3839](https://github.com/rust-bitcoin/rust-bitcoin/pull/3839) | 515a66b8   | `bitcoin`    | Forced      | Amount _unchecked constructor (4 PSBT files) |
| [#3780](https://github.com/rust-bitcoin/rust-bitcoin/pull/3780) | f4069fcd   | `bitcoin`    | No action   | SegWit capitalization (2 PSBT files, doc only) |
| [#3693](https://github.com/rust-bitcoin/rust-bitcoin/pull/3693) | b579e123   | `bitcoin`    | Forced      | Amount::MAX change (1 PSBT file) |
| [#3636](https://github.com/rust-bitcoin/rust-bitcoin/pull/3636) | e0ba1b66   | `bitcoin`    | No action   | const fn additions (1 PSBT file) |
| [#3584](https://github.com/rust-bitcoin/rust-bitcoin/pull/3584) | 4797a755   | `bitcoin`    | No action   | constructor doc standardization (3 PSBT files, doc only) |
| [#3510](https://github.com/rust-bitcoin/rust-bitcoin/pull/3510) | c2adc52e   | `bitcoin`    | No action   | touched old psbt/mod.rs; import path changes only (Transaction moved to primitives) |
| [#3486](https://github.com/rust-bitcoin/rust-bitcoin/pull/3486) | c7fbebba   | `bitcoin`    | Forced      | I/O error variant removal (2 PSBT files) |
| [#3386](https://github.com/rust-bitcoin/rust-bitcoin/pull/3386) | a17e5793   | `bitcoin`    | Forced      | Transaction Default removal (1 PSBT file) |
| [#3358](https://github.com/rust-bitcoin/rust-bitcoin/pull/3358) | 0b8c45ff   | `bitcoin`    | Forced      | Xpriv/Xpub API additions (5 PSBT files) |
| [#3256](https://github.com/rust-bitcoin/rust-bitcoin/pull/3256) | e048b7b0   | `bitcoin`    | No action   | parse() convention (1 PSBT file, internal style change, FromStr still works) |
| [#3216](https://github.com/rust-bitcoin/rust-bitcoin/pull/3216) | 18bdd92d   | `bitcoin`    | Forced      | ECDSA error types (2 PSBT files) |
| [#3048](https://github.com/rust-bitcoin/rust-bitcoin/pull/3048) | e137a2cf   | `bitcoin`    | Forced      | Key field rename (4 PSBT files) |
| [#2991](https://github.com/rust-bitcoin/rust-bitcoin/pull/2991) | 6d483585   | `bitcoin`    | No action   | touched old psbt/mod.rs; import path changes only (Sequence moved to crate root) |
| [#2955](https://github.com/rust-bitcoin/rust-bitcoin/pull/2955) | 11f28e27   | `bitcoin`    | No action   | ScriptPubkey extension traits (5 PSBT files, addition only, non-breaking) |
| [#2931](https://github.com/rust-bitcoin/rust-bitcoin/pull/2931) | dfa86921   | `bitcoin`    | Forced      | VarInt removal (2 PSBT files) |
| [#2929](https://github.com/rust-bitcoin/rust-bitcoin/pull/2929) | c59b9e3d   | `bitcoin`    | No action   | ToU64 trait (2 PSBT files, addition only, non-breaking) |
| [#2916](https://github.com/rust-bitcoin/rust-bitcoin/pull/2916) | a3026567   | `bitcoin`    | No action   | proper noun capitalization (5 PSBT files, doc only) |
| [#2910](https://github.com/rust-bitcoin/rust-bitcoin/pull/2910) | bbae0ab7   | `hashes`     | Forced      | Hash trait split into GeneralHash + Hash |
| [#2880](https://github.com/rust-bitcoin/rust-bitcoin/pull/2880) | ed514b42   | `hashes`     | Forced      | pass hash types by value |
| [#2877](https://github.com/rust-bitcoin/rust-bitcoin/pull/2877) | b904de37   | `hashes`     | Forced      | remove all_zeros, constify constructors |
| [#2760](https://github.com/rust-bitcoin/rust-bitcoin/pull/2760) | 2ec5a4b0   | `bitcoin`    | No action   | bip32 derive_xpriv (0 PSBT files; rust-psbt does not call derive_xpriv) |
| [#2746](https://github.com/rust-bitcoin/rust-bitcoin/pull/2746) | 16261c7c   | `hashes`     | Forced      | hashes trait bounds |
