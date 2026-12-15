# Design: ownership registry (W2 item 19, `dos-ownership`)

## Goal

Answer `owner_of(resource)` from a registry of owner-issued title records, so a later task
can feed the answer to the dos-kernel minter (PR #17), which today uses only the local policy
as its "authority" input and consults no owner. This task adds one crate, `dos-ownership`, and
touches nothing else.

`Registry::owner_of(resource, now_unix_ms, epochs) -> Result<OwnerRecord, OwnershipError>` is
pure: no I/O, no clock, no allocation-dependent order, no panics. `Registry::root_owner_of`
returns the human at the end of the look-through chain.

Rules (each one refuses when it cannot be met):

1. **Records.** A record is `(resource pattern, owner kid, owner kind human|machine, signer
   kid, not_before_ms, expires_at_ms, epoch)`. Patterns use the dos-authority resource syntax
   (`resource_is_valid`, trailing-`*` prefix, `covers`). Owner kind is
   `dos_authority::OwnerKind`.
2. **Admission reuses dos-authority anchors.** A record enters the registry only through
   `admit(record, &dyn TrustAnchors, now)`: the signer kid must be a trusted anchor, the anchor
   must be `Human`, its domain must cover the record pattern (the same `check_owner` rule as
   OWNER-DOMAIN), a `Human` record's owner must be its signer (a human asserts title only for
   itself), a `Machine` record's owner must not be a human anchor. `AdmittedRecord` has no other
   constructor.
3. **Closed world.** No admitted, live record covering the resource means `NoOwner`. There is
   no default owner, and `*` is an owner only if someone signed a record for `*`.
4. **Most specific wins; ties with different owners refuse.** Specificity of a pattern for a
   resource: an exact pattern beats any prefix pattern; between prefix patterns the longer
   prefix wins. If the most specific live records name more than one `(owner, kind)`, the
   answer is `Conflict`. Never first-wins. Among records of the winning level with the same
   owner, the returned record is chosen by a total order on all fields, so the answer does not
   depend on insertion order.
5. **Look-through.** A machine is itself a resource, `machine:<kid>`. A `Machine` owner's
   resources resolve through `owner_of("machine:<kid>")`, repeatedly, to a `Human`. The chain
   must reach a human within `MAX_LOOK_THROUGH` (8) steps (`TooDeep`), never revisit a kid
   (`Cycle`), and every machine record on the path must be signed by that human root
   (`LookThroughMismatch`): a human can put only its own machines in charge of its resources. A
   machine with no owner record is `OrphanMachine`. So a machine is never the root owner of
   anything.
6. **Liveness.** A record is ignored (as if absent) when `now < not_before_ms`,
   `now >= expires_at_ms`, or `epoch < epochs.min_epoch(signer)`. Ignored records do not
   create conflicts and do not win.

## Signing domain: an owner decision (escalated, not added)

Title records must be signed by their issuing owner. `dos_core::sign::Domain` is a closed set
(`decision`, `capability`, `revocation`, `consent`, `audit-head`) and none of them means
"title". Reusing `capability` would make a title record and a root capability
cross-verifiable byte strings that differ only by JSON shape: a title is not authority to act,
and domain separation exists so that shape is never the only thing between them. Adding a
`title` domain changes `dos-core` and `spec/sign.md`, which is an owner decision. It is raised
as **E-OWN-1** in `ESCALATION.md`.

Until it is decided, this crate verifies everything that does not need the signature bytes
(anchor trust, human kind, domain coverage, self-title, kind consistency) at admission, and
the resolution function is complete. Nothing in the live path calls it yet; the minter task
must not feed records from an untrusted source until E-OWN-1 lands and `admit` also checks the
signature.

## Two approaches and the choice

**A. Titles as capabilities.** Encode each title as a root `SignedCapability` issued by the
owner anchor (machine titles as a delegated link to the machine) and reuse `verify_chain_owned`
for signature, domain, kind and cycles. Pro: no new types, no new domain. Con: a title would be
a real capability. Any chain presented to the PDP could be a title record and would grant
rights; titles need `not_before` and a specificity/conflict rule that chains do not have; and a
human's title over `*` would be authority over everything. Ownership and authority to act
would be the same object, which is the conflation the theory gap (D6, F2) warns against.

**B. A separate registry of title records, admitted against `TrustAnchors` (chosen).** Small,
pure, its own error set. Reuses `OwnerKind`, `TrustAnchor`, `TrustAnchors`, `covers` and
`resource_is_valid`, so the owner domain of an anchor bounds what its owner can claim. Costs: a
signature domain is needed (E-OWN-1).

## Failure modes (every one refuses)

| Case | Result |
|---|---|
| resource empty, too long, or contains `*` (a query is a concrete resource) | `InvalidResource` |
| no live record covers the resource | `NoOwner` |
| most specific live records name two owners (or one kid with two kinds) | `Conflict` |
| record expired, not yet valid, or below the signer's epoch floor | ignored, so `NoOwner` or a less specific record decides |
| machine owner with no live record for `machine:<kid>` | `OrphanMachine` |
| look-through revisits a kid | `Cycle` |
| look-through longer than 8 steps | `TooDeep` |
| a machine record on the path not signed by the human root | `LookThroughMismatch` |
| admission: anchor store error | `StoreUnavailable` |
| admission: signer not a trusted anchor | `UntrustedSigner` |
| admission: signer anchor is a machine | `MachineSigner` |
| admission: anchor domain empty, malformed, or not covering the pattern | `OutsideDomain` |
| admission: bad pattern, bad kid hex, `not_before >= expires_at`, values beyond 2^53-1 | `BadRecord` |
| admission: human record whose owner is not the signer | `NotSelfTitle` |
| admission: machine record whose owner is a human anchor, or is the signer | `KindMismatch` |

Out of scope (later tasks): signature bytes (E-OWN-1), wire format and parser, joint ownership
(Formal Core v2 4.3: with this crate two co-owners are a `Conflict`, which refuses; joint
ownership needs its own record kind), entities beyond machines (`entity_member`), transfer and
succession, feeding the minter.

## Test plan (tests first, new files only)

- `tests/resolve.rs`: one test per row of the failure table, plus: exact beats prefix, longer
  prefix beats shorter, expired specific record falls back to the general one, same-owner tie
  is not a conflict, machine resolves to its human, two-step machine chain, root owner is
  always human.
- `tests/admit.rs`: each admission refusal; a store error refuses.
- `tests/props.rs` (proptest):
  - empty registry: every resource is `NoOwner` (removing all records leaves no owner);
  - order independence: any permutation of the records gives the same answer;
  - adding a record never makes a `Conflict` succeed silently: if the answer was `Conflict` and
    becomes `Ok` after adding record X, then X is live, covers the resource, is strictly more
    specific than the conflicting level, and the answer's owner is X's owner;
  - soundness: an `Ok` answer is a live record that covers the resource, and no live record
    covering it is more specific.

## Mapping to Formal Core v2 (`spec/formal-core-v2.md`, branch `design/formal-core-v2`)

| Formal Core v2 | Here |
|---|---|
| `title(R, H, Since, Basis)` (signed by the registry) | `OwnerRecord` with `kind = Human`, `not_before_ms` = `Since`; `Basis` not modelled (genesis only) |
| `machine_owner(M, H)`, signed by `H` | a record over `machine:<M>` with owner `H` (or another machine), signed by `H` |
| `owner_of(R, H) :- title(R, H, _, _), person(H)` | `root_owner_of` returns only `Human` records |
| `entity_member(E, H)` look-through | machine look-through only; general entities out of scope |
| integrity `:- machine_owner(M, H), !person(H)` | `OrphanMachine`, `LookThroughMismatch`, `MachineSigner` |
| `person(H)` | approximated by "a `Human` trust anchor" (identity provider out of scope) |
| R2 closed world over ownership | `NoOwner`, no default |
| R3 negation only over blocking facts | expiry and epoch floors only remove records |
| R4 unknown owner means DEFER | the caller maps every `OwnershipError` to DEFER `ownership_unclear` (trusted-path 2.2); this crate never answers ALLOW |
| R6 time explicit, half-open | `[not_before_ms, expires_at_ms)`, `now` is a parameter |
| 4.3 joint ownership | not modelled; equal-specificity co-owners refuse as `Conflict` |
