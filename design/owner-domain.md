# Design: owner domain on trust anchors (OWNER-DOMAIN)

## Goal

The Theory of Liberty says a machine's scope must stay inside its human owner's property
scope, a delegation is valid only over resources the delegator owns and has explicitly
delegated, and every machine has an identifiable human owner.

Today `KeyStore::verifying_key(kid, now) -> Option<[u8; 32]>` returns only a public key. A
trusted root can mint a capability over ANY resource, so nothing ties a root to what its
owner owns. Attenuation already guarantees every child is inside its parent (U-ATTEN), so
the only missing link is root versus owner.

New invariant **OWNER-DOMAIN**: a trust anchor carries an owner domain (a non-empty set of
resource scope patterns, same trailing-`*` syntax as capability resources) and an owner
kind (`human` or `machine`). A chain is valid only if

1. the root's anchor has kind `human` (a machine is never the ultimate authority over a
   human; a chain rooted at a machine anchor is refused),
2. the anchor's domain is non-empty and every item is a valid resource pattern,
3. every resource of the root capability is covered by some item of the domain.

Because every later link narrows its parent, every capability of the chain, and so
everything the chain grants, is inside the domain (Lean: `owned_chain_within_domain`).
An anchor with no domain is refused (fail closed). Migration: write the domain `["*"]`
deliberately, which says "this owner owns everything" and is visible in review.

## Two approaches and the choice

**A. Extend `dos_core::store::KeyStore`** (return a struct, or add a default method
`domain(kid)`). Touches the trusted core trait and every implementor (about 25 impls in
dos-audit, dos-pep tests, dos-gateway, dos-ui and others). A default method that returns
"no domain" would either fail closed and break every existing user, or fail open and make
the new check silently absent.

**B. New trait `TrustAnchors` in dos-authority** next to the chain code, returning
`TrustAnchor { key, domain, kind }`, and a new entry point `verify_chain_owned` (and
`BuiltinPdp::decide_owned`). `KeyStore` and `verify_chain` are untouched.

**Choice: B.** It is the least invasive: dos-core stays source compatible, no existing
implementor changes, and the domain logic lives in the crate that owns resources and
`covers`. Compatibility: `verify_chain` keeps working exactly as before for deployments
that do not configure domains (it is the documented "unscoped" path and enforces no
ownership); any deployment that moves to `verify_chain_owned` is fail closed per anchor.
Both entry points share one private implementation so the checks cannot drift. The cost is
that a caller who forgets to switch keeps the old behaviour; this is listed in
ESCALATION E15 for the owner to decide when `verify_chain` becomes owned-only.

dos-pep does not call `verify_chain` (it verifies signed decisions), so it does not change.

## Check order

Same as `design/authority.md`, with step 2 extended. After the root signature verifies
(step 2) and before attenuation: anchor lookup (store error `store_unavailable`, unknown
`untrusted_root`), kind (`machine_root`), domain (`empty_domain`, `bad_domain`), root
resources inside the domain (`root_outside_domain`). The domain is read at verification
time, so narrowing it after issuance invalidates every chain issued under it.

## Failure modes (each must refuse)

- root resource outside the domain (single item, one of several items, pattern wider than
  the domain pattern, `*` root under a narrow domain)
- delegated child outside the domain (already refused as `resources_amplified`; a forged
  child signed correctly by the holder, cannot get through)
- machine-kind anchor
- empty domain; domain item that is not a valid pattern (empty string, `*` in the middle)
- domain narrowed after issuance
- anchor store error, unknown kid, anchor key that fails strict checks
- wrong root signature (still `bad_signature`, domain does not mask it)

## Test plan

`crates/dos-authority/tests/owner_domain.rs`: one test per failure mode above, a positive
case, the legacy path unchanged, the PDP `decide_owned` deny and allow, and proptests: for
any valid owned chain every capability resource is covered by the domain; a root outside
the domain never verifies; any chain verified owned also verifies unscoped (owned is
strictly stricter). Lean: `formal/authority/Authority.lean`, theorem
`owned_chain_within_domain` plus refusal theorems, mutation-checked.

## Update 2026-12-02 (E15 decided)

The owner chose to make `verify_chain` owned-only now. `verify_chain_owned` and
`BuiltinPdp::decide_owned` are gone; `verify_chain` and `BuiltinPdp::decide` take
`TrustAnchors`. The "legacy path unchanged" test and the "owned implies unscoped" property
above are replaced (see `design/e15-owned.md`). In Lean, `verifyOwned` is now the model of
`verify_chain` and `grantsOwned` of `decide`; the theorems named above keep their statements.
