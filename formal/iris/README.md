# Rocq / Iris proofs of the delegation-chain walk (imported)

Imported on 2026-11-28 from the owner's private repo `Aliipou/sg-rust-verif-lab`
(branch `ci/verification`, `formal/iris`, `scripts/check-*.sh`, `status/REFINEDRUST.md`).
Rocq 9 with Iris and HeapLang.

## What it is
A HeapLang model of `validate_chain` from the OLD kernel (`Aliipou/sluicegate@c731f31:authgate-kernel`, formerly `oracle/sluicegate-py/authgate-kernel`
`dag.rs`, leaf first), and machine-checked proofs about it: attenuation never amplifies rights,
the walk respects depth, epoch, signature, root, resource and parent binding, and a bundle-lookup
variant with a key-aware signature oracle (`root_key` vs `issuer_key`). `Print Assumptions` is
checked by `scripts/check-assumptions.sh`: the only assumptions any headline theorem depends on
are `sig_ok`, `sig_ok_pred` and `sig_ok_spec` (the abstract signature oracle).

## What it is NOT
- It models the frozen oracle's `dag.rs` at the time of import, which has NO per-node expiry check
  and NO DELEGATE-right check on parents. The newer rules (and the Lean models under
  `formal/authority/`) are not in this Rocq model. It is a proof about the old design, kept as
  prior art and as a second, independent prover (Rocq next to Lean).
- It is a model, not a proof of any Rust source. The Rust-level work is `verif/refinedrust/`
  (see `HISTORY-refinedrust-2026-11-22.md` for the first attempt: toolchain built, no proof).
- Ed25519 and the SHA-256 issuer binding are abstracted (`sig_ok`, a Bool `binds_parent`).

## Not yet wired into CI
Building needs opam, Rocq and Iris (about an hour cold). A job is not added here until it has
caches and has run once. Run locally with `formal/iris/scripts/check-assumptions.sh` in an
environment where `dune`, Rocq and Iris are on PATH.
