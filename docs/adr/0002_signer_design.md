# Signer Design Decisions

* Status: in-progress
* Date: 2026-12-10

Living record of the `Signer` role design decisions.

## Roles Own Workflow, `Psbt` Owns Data

A signing API directly on `Psbt` couples the data structure with the signing
workflow. By removing `Psbt::sign` and signing through `Signer`, that coupling
is broke.

## Verification Produces Evidence

Following *Parse, don't validate*[^1]: a check that returns `Ok(())` lets the
caller discard the proof and forces the next consumer to re-derive what was
just checked.

```rust
let signer = Signer::new(psbt)?;        // Owns the PSBT, rejects un-signable state.
let set = signer.signing_set([0, 1])?;  // Structural and fee-inflation checks.
let sigs = set.sign(&keys, &secp)?;     // Produce detached signatures.
let signer = signer.apply(sigs)?;       // Atomic write.
```

The fee-inflation attack[^2] is why `signing_set` takes an explicit set
of indexes: the caller declares which inputs are theirs and they intend to
sign. Strict signing requires one of two conditions. First, every input in
the set is P2TR with a non-ANYONECANPAY sighash: every released signature
then commits to *all* input amounts (BIP-341), so a forged value invalidates
every signature of the set. A Taproot signature cannot cover ECDSA or
ANYONECANPAY signatures: an alternative spending path on the P2TR input
lets a malicious coordinator omit that signature from the final transaction,
freeing the harvested ECDSA signatures from the all-amount commitment, which
it can then recombine across signing sessions with forged amounts. Second,
every input carries a verified `non_witness_utxo`, so each amount is
cryptographically authenticated independently and no claimed fee can be
forged. A `signing_set_unchecked` which skips the fee-inflation checks is
exposed for scenarios where the caller knows they are safe.

Verification returns a value whose type is the proof. `SignableInput` is a
private struct created by `SignableInput::new()`, which runs every structural
check upfront: index bounds, funding UTXO, output type, sighash validity,
script matching, taproot key consistency, and sighash agreement with existing
signatures. The `sign` method works on `&SignableInput`, so checked data is
exactly what gets signed. This also allows splitting the input parameter with
secret materials (e.g. keys). `SignableInput` carries a lifetime borrowed from
the `Psbt` it was verified against, it can never reach a different `Signer`.

Staging all structural checks in `SignableInput::new` leaves the signing methods
nearly infallible: ECDSA signing cannot fail (an unrecognized key is simply
skipped), and taproot signing fails only when collecting every prevout for a
non-ANYONECANPAY sighash. However, not signing an input of a given `signing_set`
is an error in order to guarantee fee-inflation protection. `apply` validates
all indices before mutating anything, so it either succeeds completely or has
no side-effects.

## Multi-Round Signing

`apply` consumes and returns `Self`, so the `Signer` supports multiple signing
rounds with different key sets or settings.

[^1]: Alexis King, "Parse, don't validate", 2019. <https://lexi-lambda.github.io/blog/2019/11/05/parse-don-t-validate/>
[^2]: Bitcoin Optech Newsletter #101, "Fee overpayment attack on multi-input segwit transactions". <https://bitcoinops.org/en/newsletters/2020/06/10/#fee-overpayment-attack-on-multi-input-segwit-transactions>
