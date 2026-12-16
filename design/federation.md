# Federation: handshake, nested scopes, pledges, exit, plural issuers (workstream G)

Status: implemented on `ws/amend` in `crates/dos-govern/src/federation/` and
`formal/core-v2/Federation.lean`. Findings: J1-19, J2-14/18/19/31/32, J3-17, J6-11, J7-28,
J8-19/20. Decisions: E42 (one closed core), PROVISIONAL.

## 1. Shape

"One kernel" means one specification and one trusted computing base (one constitution hash),
never one authority. There is no central registry, gateway, minter or root key in this layer:
each party runs its own instance, chooses its own kernel, and meets others peer to peer.

## 2. Constitution-hash handshake

At the start of every interaction both parties send a signed hello (`dos-hello/v1`, domain
`gov-hello`): party key, constitution hash, scope id, scope floor hash, a fresh 32-byte nonce,
time. Each side (`Party::accept`) checks, in order: the peer's signature; not ourselves; the
peer's constitution hash and our own hello's equal our pinned hash (else
`constitution_mismatch`, refused, never negotiated, J1-19); freshness within `max_skew`;
nonce not seen (replay). Both derive the same transcript: SHA-256 over the two hello digests in
sorted order. `Party::begin(transcript)` starts one interaction and refuses a second use
(`handshake_reused`) or a transcript with no completed handshake (`no_handshake`).

Lean: `handshake_proceed_iff`, `mismatch_refuses`, `bilateral_same_transcript`,
`bilateral_same_constitution`, `no_interaction_without_handshake`,
`one_interaction_per_handshake`. Vectors: `crates/dos-govern/tests/vectors/handshake/`.

## 3. Nested scopes

A scope has a parent (or none) and a rights floor (ops that always need individual consent).
`ScopeTree::add` refuses a root whose floor lacks any right op and a child whose floor lacks any
op of its parent's (`floor_lowered`). A local rule may waive an op only if no scope on the chain
has it on its floor (`check_waiver`, `floor_right`). Jurisdiction is membership, not territory:
a scope binds only its live pledged members. Lean: `child_floor_contains_ancestor`,
`local_rule_cannot_lower_floor`, `binds_only_members`.

## 4. Pledges and authority

Membership is an individual signed pledge (`dos-pledge/v1`, domain `gov-pledge`) naming the
scope, the constitution hash and a finite term (at most about five years). A scope root's
authority is the number of distinct persons with a live pledge; below the threshold,
`authority_below_threshold`. Lean: `authority_needs_live_pledges`.

## 5. Exit and portability

Exit (`dos-exit/v1`, domain `gov-exit`) needs only the member's own signature. A pledge is live
only if no exit of the same person from the same scope lies in `[since, t]`, so after exit only
a newer pledge, which only the member can sign, binds them again. Lean: `exit_unblockable`,
`exit_never_adds_members`.

`federation::export::export` builds an owner's export with no operator input: every grant and
consent record naming the owner (each still verifiable under its original dos-core domain and
signer), the owner's audit entries in full, and only the content commitments of other people's
entries, so the chain recomputes to the head without disclosing others. The instance signs it.
`Export::verify` (for import into another instance) checks the instance signature, the
constitution, each record's own signature and that it concerns the owner, each full entry names
the owner, the chain to the head, and optionally an anchored head the owner holds. Lean:
`export_complete_grants`, `export_complete_consents`, `export_complete_audit`,
`export_only_owner`.

## 6. Plural issuers

`IssuerSet::new` refuses fewer than two issuers or a threshold below two. Signatures count once
per issuer; outsiders and invalid signatures are ignored. Used for amendment proposers and
witness runners. Lean: `no_single_authority`.

## 7. Threat model

| Attack | Result |
|---|---|
| Peer on another constitution (forked core) | refused at hello |
| Peer lies about its constitution hash | it then must run our core; the handshake does not prove what a peer runs (see 8) |
| Replay of an old hello | nonce seen or stale |
| Reuse of one handshake for many interactions | `handshake_reused` |
| Child scope waiving a parent's floor right | `floor_lowered` / `floor_right` |
| Scope claiming authority without people | `authority_below_threshold` |
| Operator blocking exit | exit needs no operator signature; the model has no operator input |
| Export with a missing or forged entry | chain breaks or signature fails; re-signed omission still breaks the chain |
| Export smuggling another person's record | `export_foreign_record` |
| One key as the authority | `single_authority` |

## 8. What it does NOT do

- The handshake proves a peer *claims* our constitution and holds its key; it does not attest
  the peer's software (remote attestation is out of scope).
- Mutual defence duties (J2-14) are not here: propagating a verified violation finding and the
  bounded duty to act are left to the owner (ESCALATION E-G4). The kernel never acts punitively
  (E37).
- Commons admission by the domain's owners (J2-31) is modelled as the pledge and vote rules;
  there is no admission workflow UI.
- The export chain is this format's own; binding it to `dos-audit`'s entry hash is follow-up
  work (E-G2). Persistence of the seen-nonce store across restarts is the caller's job.