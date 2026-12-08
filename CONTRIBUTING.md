# Contributing

- [Architecture Decisions](#architecture-decisions)
- [Development Workflow](#development-workflow)
  - [Managing Changes](#managing-changes)
  - [Mutant Tests](#mutant-tests)
  - [Fuzz Tests](#fuzz-tests)
  - [Integration Tests](#integration-tests)
- [Policies](#policies)

We have a dedicated developer channel on IRC, #bitcoin-rust@libera.chat where
you may get helpful advice if you have questions.

## Architecture Decisions

Important architectural decisions are documented as Architecture Decision
Records (ADRs) in the [`docs/adr/`](docs/adr/) directory. These records
explain the rationale behind major design choices and are essential reading for
contributors looking to understand the project direction.

- [ADR-0001]: Deprecating the V0 API - Plans for transitioning away from the v0
  module to establish v2 as the primary API.
- [ADR-0002]: Signer Design Decisions - Design decisions for the PSBT signing
  interface.

## Development Workflow

We use [`cargo-rbmt`][rbmt] for managing toolchains, lockfiles, and common
development tasks.

```bash
cargo rbmt test
cargo rbmt lint
cargo rbmt fmt
```

Some helpful [cargo aliases](.cargo/config.toml) follow the comma-prefix
convention.

### Managing Changes

Commit messages should follow the [Conventional Commits] spec. This allows
tooling to help us build our [`CHANGELOG.md`](CHANGELOG.md).

Notable changes are tracked in the [`CHANGELOG.md`](CHANGELOG.md) following
the [Keep a Changelog] convention. A brief entry should be added under the
`Unreleased` heading for user-facing changes. Internal refactors and CI-only
changes generally don't need an entry.

### Mutant Tests

[`cargo-mutants`][cargo-mutants] finds gaps in our tests. CI checks for
new mutants on every PR. Running `cargo rbmt tools` will install the correct
version locally.

```bash
# Changes on a branch, three dots isolates changes to just on branch
git diff master... | cargo ,mutants --in-diff /dev/stdin -- -- -Z unstable-options --fail-fast
# Single file
cargo ,mutants --file "src/consts.rs" -- -- -Z unstable-options --fail-fast
```

The `-- -Z unstable-options --fail-fast` is guidance from the [mutants
book] to help speed things up.

### Fuzz Tests

Fuzz tests live in the [`fuzz/`](fuzz/) directory, a separate workspace
to keep the tooling dependency versions from effecting tests. They use the
[`cargo-fuzz`][cargo-fuzz] harness. Since this a
separate workspace, all fuzz commands should be run from the `fuzz/` directory.

```bash
# Run a single target for 5 minutes
cargo ,fuzz run deserialize_v2 -- -max_total_time=300
```

If the fuzzer finds a crash, use `cargo ,fuzz fmt <target> <artifact>` to decode
the input that triggered it.

### Integration Tests

The [`bitcoind-tests/`](bitcoind-tests/) package contains integration tests
that run against real Bitcoin Core instances. A separate package is used so that
bitcoind version flags don't pollute the rust-psbt crate. The package has its
own lockfile so that it doesn't affect dependency version resolution.

```bash
cargo rbmt integration
```

## Policies

We follow [rust-bitcoin] policies unless otherwise stated here.

[ADR-0001]: docs/adr/0001_deprecate_v0_api.md
[ADR-0002]: docs/adr/0002_signer_design.md
[rust-bitcoin]: https://github.com/rust-bitcoin/rust-bitcoin/blob/master/CONTRIBUTING.md
[cargo-mutants]: https://mutants.rs/
[cargo-fuzz]: https://github.com/rust-fuzz/cargo-fuzz
[mutants book]: https://mutants.rs/fail-fast.html
[rbmt]: https://crates.io/crates/cargo-rbmt
[Conventional Commits]: https://www.conventionalcommits.org/en/v1.0.0/#specification
[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
