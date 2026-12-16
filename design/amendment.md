# Amendment: entrenched core, amendment bundles, votable domains (workstream G)

Status: implemented on `ws/amend` (base `task/td3-td8-td9`, PR #25, Formal Core v2). Decisions
relied on: E42 (amendment) and E39 (rights-clarity gate for amendments and transitions), both
PROVISIONAL (lead decision 2026-12-15, owner may override). Findings: J1-01, J2-21, J2-33,
J3-01, J4-30, J6-10/11, J7-12, J8-04, J8-07, J2-05/31 (votable domains).

## 1. Goal

The theory says the axiom core is closed: no vote, quorum, owner or operator can add an axiom
or weaken one; only derived rules change, and only as conservative extensions, with no sudden
decree and no harm to vested rights. This workstream turns that into three mechanisms:

1. **Entrenched core gate (CI).** The `#print axioms` inventory and the entrenched
   declarations of Formal Core v2 are pinned. Any change that adds an axiom or alters an
   entrenched definition fails CI.
2. **Amendment bundles (runtime).** A change to the derived policy layer is a signed bundle
   verified by `dos_govern::amend::verify`. It passes only as a conservative extension of the
   core, with a machine-checked Lean witness, a time lock on loosening, a vested-rights check
   and a rights-clarity check.
3. **Votable domains.** Typed matter classes over declared commons; a vote binds only those
   who voted yes and is void over individually owned objects; the votable set and the rights
   set are disjoint (Lean).

## 2. Two tiers

| Tier | What | How it changes |
|---|---|---|
| Entrenched core | `CoreV2.lean` decision semantics (veto clauses `HardDenied`/`DenyMatches`, closed veto-reason list `DenyReason`/`DeferReason`, `evaluate`, `decideP`, consent and delegation rules, `layer0_frozen`), the amendment model's core (`coreDenies`, `allRights`, `minNotice`, `Admissible`, `Votable`/`IsRight`, `VotePasses`), the federation rules (handshake, scope chain, pledges, export, plural issuers) | Never by an amendment bundle. Only by a new pin (`entrenched_gate.py pin --rfc`), which yields a **new constitution hash**: a new constitution identity, not an edit of the old one. Peers on the old hash refuse it (design/federation.md). See docs/RFC-PROCESS.md. |
| Derived layer | `Policy`: layer-1/2 denies, vote rules, commons, extra floor ops, notice period | Amendment bundles, verified at runtime. |

## 3. The entrenched-core gate

Files: `formal/core-v2/entrenched.lock.json`, `formal/core-v2/CONSTITUTION`,
`scripts/entrenched_gate.py`, `scripts/entrenched_gate_mutants.py`,
`.github/workflows/entrenched.yml`.

- The lock lists, per core file, the entrenched declarations with the SHA-256 of their
  source text (comments removed, trailing spaces removed; documentation may change, logic may
  not), and the inventory: every theorem with the axioms `#print axioms` reports.
- The axiom ceiling `{propext, Quot.sound, Classical.choice}` is hard-coded in the gate, so a
  lock that allows more is refused (`axiom_ceiling_raised`).
- The constitution hash is SHA-256 of the canonical JSON of `{format, allowed_axioms,
  entrenched}`; the inventory is not in it, so adding a theorem keeps the hash. It is pinned
  a second time in `CONSTITUTION`, so editing the lock to rubber-stamp a change is caught
  (`constitution_changed`); a real core change edits both, which is the visible RFC diff.
- `check` fails on: `axiom` declarations, `sorry`/`admit`/`native_decide`/`implemented_by`/
  `extern`, a core file the lock does not list, an entrenched declaration missing or changed,
  a file that does not elaborate, a theorem using an axiom outside the ceiling, a pinned theorem
  missing or using an axiom it did not use, and a theorem not in the inventory.
- `update-inventory` adds new theorems (a conservative extension) and refuses everything else.
- Mutants (`entrenched_gate_mutants.py`, CI job): 17 of 17 killed, including a new axiom, a
  `native_decide` proof, an `@[extern]` opaque, the hard-deny layer changed, a veto reason
  added, a right op made votable, a vote over an owned object allowed, an entrenched theorem
  removed, the ceiling raised, a rubber-stamped lock, a theorem whose axioms grew, an unlisted
  core file, an unpinned theorem, a pinned theorem removed, the handshake skipping the
  constitution check, a scope chain that may lower the floor, and a zero notice period.

Note for workstreams A to F: they change `CoreV2.lean` in parallel. When their branches land,
each entrenched change fails this gate until the owner approves a re-pin (ESCALATION E-G1).
That is the intended behaviour: a change to the decision semantics is a constitutional change.

## 4. The derived policy and its rule

`Amendment.lean` / `crates/dos-govern/src/policy.rs` (one Rust function per Lean definition):

- `Permits P reg a` = not denied by `P`, and either every owner of the (undisputed, titled)
  resource consented (`Unanimous`), or the op is not on `P`'s floor and a vote passes.
- `VotePasses`: a vote rule for the act's typed matter over the act's resource, which is a
  declared commons nobody owns, with `k` distinct yes voters from the electorate, and the act
  binds only yes voters.
- `Admissible P reg`: every core deny kept, no new layer-0 deny (no new axiom), every right
  op on the floor, notice at least 7 days, every vote rule `k >= 1` over a declared commons
  with a duplicate-free electorate, and no commons that an individual owns.
- `Tightens P Q`: `Q` keeps every deny of `P`, has only vote rules that are narrower than one of
  `P`'s (same matter and scope, higher `k`, smaller electorate), fewer commons, a larger floor,
  a longer notice period.

## 5. Amendment bundles

Wire format (`dos-amendment/v1`, JCS, exact field sets, unknown fields refused):

```
envelope = { bundle, proposers: [{key, sig}], owners: [{person, sig}],
             witnesses: [{key, sig, axioms, lean}] }
bundle   = { format, constitution, base (policy hash), base_version, version, proposal,
             proposed_at, not_before, changes: [change], vested_signers: [person],
             nonvacuity: act, witness: {model, source} }
change   = add_deny | remove_deny | add_vote | remove_vote | add_commons | remove_commons
         | add_floor | remove_floor | set_notice          (closed set; anything else refused)
```

Signatures use the domain `decision-os/v1/gov-amendment` (proposers and vested owners) and
`gov-witness` (witness runners); `crates/dos-govern/src/sig.rs` explains why these never collide
with dos-core's domains.

`verify` checks, in order (first failure answers): constitution hash equal; base is the
current policy's hash; version is current + 1; k-of-n proposer signatures (an issuer set needs
k >= 2, so no single proposer); every declared vested signer signed; changes apply cleanly;
the result is `Admissible`; class and time lock; vested grants; rights clarity; non-vacuity;
witness model hash, witness source hash, k-of-n witness attestations naming only ceiling axioms.

**Time lock.** Tightening (`Tightens base next`) may take effect at once. Anything else is a
loosening and needs `not_before >= max(proposed_at, first_seen) + base.notice`, where
`first_seen` is when this instance first published the bundle (its notice log), so a
backdated `proposed_at` gains nothing, and `base.notice` is the notice period of the policy being
replaced, so a loosening cannot shorten its own notice. Lean: `no_widening_before_notice`
(before the notice ends nothing is permitted that the old policy did not permit),
`tightening_immediate`, `loosening_waits`.

**Vested rights.** A grant is reduced when the new policy denies its `(res, op)` and the old one
did not. Every reduced grant's grantor must be in `vested_signers` and must have signed.
Lean: `vested_not_reduced`. Amendments cannot touch titles or consents at all (no change kind
exists), and revoking a grant is the grantor's own act (workstream A), never an amendment.

**Rights clarity (E39).** For every resource of the registry and every commons of either
policy, clear (undisputed and titled, or a declared commons) under the old policy implies clear
under the new one. Per resource, never aggregate; the count cannot fall
(`clarity_count_mono`). Registry transitions use the same gate plus "no owner leaves a title
without a signed release" (`clarity::check_transition`, Lean `TransitionOK`,
`transition_keeps_owners`, `transition_trans`).

**Consistency witness.** `witness::source` generates a Lean file: the pinned
`Amendment.lean` (embedded at build time) plus the bundle's instance and three theorems by
`decide`: `bundle_valid : ValidAmendment ...`, `bundle_nonvacuous : Permits next reg act` (the
amended model is not vacuous: some act is permitted) and `bundle_class` (tightening or not). The
bundle names the source hash; the verifier regenerates the source from the bundle and its own
state and compares; at least two witness runners from an independent issuer set sign that Lean
exited 0 and the theorems use only ceiling axioms (`witness::run_lean` does the run). Because the
witness is decided by Lean from the same definitions, Lean disagreeing with the Rust verifier
shows up as a witness failure (test `lean_checks_the_witness`: a bundle Rust refuses also fails in
Lean).

## 6. Votable domains

`votable::tally`: refuses a right op (`vote_right_op`), an owned scope (`vote_over_owned`), a
floor op (`floor_right`), a matter with no rule or a scope that is not a declared commons
(`vote_no_rule`). Ballots are signed (`gov-ballot`), bound to the motion hash, count once per
voter, only from the electorate; a voter with any valid `no` ballot is not yes. The outcome lists
exactly who is bound (the yes voters) and who is not. Lean: `votable_rights_disjoint`,
`vote_never_permits_right`, `vote_void_on_owned`, `vote_binds_only_consenters`,
`right_needs_every_owner`, `admissible_right_not_votable`.

## 7. Threat model

| Attack | Result |
|---|---|
| Add an axiom, or prove with `native_decide`/`extern` | CI gate fails (mutants) |
| Change a veto clause, the veto-reason list, rights non-votability | CI gate fails, or the constitution hash changes and every peer refuses |
| One compromised proposer key | Not enough: k >= 2 of n proposers |
| One compromised witness runner | Not enough: k >= 2; a forged witness for a source other than the regenerated one does not match |
| Amendment removing a core deny, a right from the floor, or adding a layer-0 deny | `not_admissible` |
| Vote over an owned object or a right | void (`not_admissible` at amendment time, `vote_over_owned`/`vote_right_op` at tally) |
| Loosening as a surprise (Friday morning decree) | refused until the old notice period has passed from public notice |
| Backdating `proposed_at` | notice counts from the instance's own `first_seen` |
| Loosening that shortens its own notice | notice is the old policy's |
| Tightening that silently cuts an owner's grant | `vested_grant_reduced` unless the grantor signed |
| Making a resource unclear (e.g. un-declaring a commons) | `clarity_regression` |
| Vacuous policy (nothing permitted) | `non_vacuity_failed` |
| Unknown change kind (a new kind of rule) | `malformed` |
| Replay of a bundle on another base or version | `base_mismatch` / `version_not_next` |

## 8. What it does NOT do

- It does not decide which derived rules are wise; it only keeps them inside the core.
- It does not prove the Rust verifier equal to the Lean model; the link is the shared
  vectors, the property tests and the Lean witness of each bundle (Lean decides
  `ValidAmendment` independently).
- `first_seen` and the public notice log are trusted inputs of the instance. Anchoring the
  notice log (workstream E) is what makes them checkable by others.
- Persons and resources are `u64` ids in the policy model; mapping them to keys and resource
  names is the registry's job (workstream F).
- The gate does not stop the owner from re-pinning the core; it makes a re-pin a new
  constitution identity that every peer sees.
- No conformance area yet: the vectors live in `crates/dos-govern/tests/vectors/` (adding an
  area needs both adapters, ESCALATION E-G3).