# Design: `verify_chain` becomes owned-only (E15)

## Goal

Owner decision on ESCALATION E15 (Ali, 2026-12-02): the OWNER-DOMAIN check is no longer
opt-in. `verify_chain` in `crates/dos-authority` gets today's `verify_chain_owned`
semantics and is the only chain verifier: the root's trust anchor must be a human's, its
domain well formed and non-empty, and every root resource covered by the domain. No
unscoped public path remains.

Out of scope: E16 (`not_before`, depth counter), changes to `KeyStore` in dos-core
(revocation notices still verify against a `KeyStore`; they are not chains).

## Two approaches and the choice

**A. Keep both names, make `verify_chain` call the owned path and deprecate
`verify_chain_owned`.** Smaller diff for other branches, but two names for one thing,
and a deprecated alias invites confusion about which is the safe one.

**B. One function.** `verify_chain` takes `&impl TrustAnchors` instead of `&impl KeyStore`;
`verify_chain_owned` and `BuiltinPdp::decide_owned` are removed; `BuiltinPdp::decide` takes
anchors. The owner check runs unconditionally in the shared private `verify_inner`
(the `Option` that made it skippable is gone).

**Choice: B.** The type system then enforces the decision: a caller holding only a
`KeyStore` cannot verify a chain (a `compile_fail,E0277` doctest in `lib.rs` pins this).
No other workspace crate depends on dos-authority (checked: `grep -rln dos_authority`
outside the crate finds only its own Cargo.toml and the formal workflow), so dos-pep,
dos-gateway and dos-cli need no change. `verify_inner` stays private; it has one caller.

## Failure modes (each must refuse)

Same list as `design/owner-domain.md`, now for every verification: machine anchor
(`machine_root`), empty domain (`empty_domain`), malformed or oversized domain
(`bad_domain`), any root resource outside the domain (`root_outside_domain`), unknown
anchor (`untrusted_root`), anchor store error (`store_unavailable`). New attacks in
`tests/redteam_owned.rs`: machine anchor with `*` domain, PDP with a leaf inside but root
outside the domain, `*` root under a narrow owner, pattern root over an exact domain
item, sibling prefixes, an intermediate `*`-owner not lending its domain to the root,
re-rooting at a delegate, one foreign root resource, signature checked before domain,
store failure.

## Migration

A deployment that trusted keys without domains writes each anchor as a human owning
`["*"]` explicitly (visible in review). Machine keys cannot be roots.

## Test plan

Existing suites run unchanged against owned-only `verify_chain` (the test `Keys` fixture is
also a `TrustAnchors`: human, domain `*`). `owner_domain.rs`: the legacy-path test becomes
`no_unscoped_path_remains`; the "owned implies unscoped" property becomes "owned under any
domain implies owned under `*`, `*` accepts every root, machine never". Mutants: drop the
human guard, drop domain coverage, drop the empty-domain guard, drop the `check_owner`
call; each must fail tests. Kani: `anchor.rs::proofs::owner_check_accepts_exactly_human_covered_roots`.
Lean (RUST_REWRITE rule 7: no theorem statement is edited): `verifyOwned` models the Rust
`verify_chain` and a new `grantsOwned` models `BuiltinPdp::decide`. The un-owned `verify`
and `grants` stay in the model unchanged as the chain checks without step 2b, so every
existing theorem keeps its statement; new theorems lift them to the owned verifier
(`verifyOwned_verify`, `grantsOwned_grants`, `*_owned_invalid`, `grantsOwned_within_root`)
and add `grants_within_domain` and `root_outside_domain_refused`; `witness_owned_*` refuse
one per guard. (An earlier draft renamed `verify` to `chainOk` and rewrote the existing
statements; that was dropped because it edits theorem statements.)
