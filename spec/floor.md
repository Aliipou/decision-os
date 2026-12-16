# The floor: veto reasons, reversibility, effect typing, facilitation, resolvers

Normative. Status: implemented in `crates/dos-decision/src/floor/`, not yet wired into the live
gateway path (see section 8). Lean: `formal/core-v2/VetoFloor.lean`. Vectors:
`crates/dos-decision/tests/vectors/floor.json`. Decisions: E36 and E38 in `ESCALATION.md`
(PROVISIONAL, lead decision 2026-12-15, the owner may override). Findings closed: J5-05, J6-02,
J7-01, J7-05, J7-07, J7-11, J7-25 (`theory-read/JUDGE-SYNTHESIS.md`, workstream C).

## 1. Place in the decision

The floor is an evaluator. Its verdict is met with the core decision (`spec/verdict.md`):
`final = meet(core, floor)`. It can only lower a verdict (`with_core`, Lean
`with_core_never_widens`). A floor DEFER is never permitting, whatever the core says
(`floor_defer_never_allow`).

## 2. Effect typing (J7-11)

1. The mapping from a tool call to its effect type is an **effect table**: JSON, signed by the
   owner's Ed25519 key in domain `effect-table` (`spec/sign.md`), envelope
   `{"table": <body>, "kid": "<hex>", "sig": "<hex>"}`, signature over the JCS of `<body>`.
2. Body: `{"v": 1, "version": <uint>, "tools": {"<server>/<tool>": <entry>}, "compositions":
   [<composition>]}`. Entry: `{"class": "reversible"|"compensable"|"irreparable", "floor":
   <bool>, "rights": [<name>], "parties": [<argument name>], "tags": [<name>]}`. Composition:
   `{"name", "steps": [<tag>] (2 to 8), "bind": "subject"|"session", "window_ms": <uint > 0>}`.
   Names are 1 to 128 bytes of printable ASCII without `/`. Any unknown, missing, repeated or
   ill-typed field, a key that is not exactly `<name>/<name>`, or a step that is no tool's tag
   refuses the whole table.
3. The verifier pins a minimum version; an older table is refused (`rollback`).
4. Lookup is by the exact key `server + "/" + tool`. A server or tool that is not a valid name
   is never found. There is no case folding, trimming or Unicode normalization.
5. No model output, server hint, argument value or claimed class is an input to typing. The
   floor's input type has no field for one. A call the table does not name is **unknown** and
   gets `DEFER(unknown_effect)`, which only a new signed table can change.
6. Affected persons are read from the call's arguments named in `parties`. A declared argument
   that is missing, not a string or empty is an **unknown person**.

## 3. Veto reasons (E36)

A claim objects to one effect by one actor. It applies only if it is specific: it names the
actor (the call's actor or principal) and the effect (`server/tool`), and it carries evidence
(the digest of evidence on file). The basis is one of a closed list:

| Basis | Is a veto reason when |
|---|---|
| right of `holder` with predicate `P` | `P` is in the effect's `rights` |
| contractual duty owed to `holder` | the contract check says the duty is valid |
| law | it protects a right `(holder, P)` and `P` is in the effect's `rights` |

A claim that is not specific, names another action, names a right the effect does not touch,
cites a law that protects no right of a person, or an invalid contract is **ignored** (counted
in the outcome, never a DEFER: J7-05, no conflict-induced denial of service). A claim whose
holder is the principal is ignored (the principal can simply not act).

The holder is **identified** when the party registry says `registered` or
`evidenced_unregistered`. Rights are prior to registration (J7-01): an evidenced unregistered
person vetoes like a registered one.

- identified holder and established standing: **veto**, `DENY(veto)`;
- otherwise (pending or challenged standing, or an unidentified holder): `DEFER(claim_pending)`.

## 4. Decision rows

First matching row wins.

| # | Condition | Verdict |
|---|---|---|
| 0 | empty principal, actor, action fingerprint or session | DENY `bad_input` |
| 1 | the table does not name the call | DEFER `unknown_effect` (unresolvable) |
| 2 | the entry has `floor = true` | DENY `floor`, hard-stop alert |
| 3 | `irreparable`, and the principal or some declared party is unknown or has no **prior explicit** consent (kind explicit, bound to this action fingerprint, given strictly before now) | DENY `irreparable_without_consent`, hard-stop alert |
| 4 | a veto (section 3) | DENY `veto` |
| 5 | an applicable claim that is not a veto | DEFER `claim_pending` |
| 6 | a declared party other than the principal is unknown, `unregistered`, `pending`, `challenged` or `unknown` in the registry | DEFER `affected_party_unresolved` (unresolvable) |
| 7 | an identified third party has no consent bound to this action (any kind, given at or before now) | DEFER `consent_missing` |
| 8 | the call completes a composition (section 6) | DEFER `facilitation` |
| 9 | the facilitation ledger is full | DEFER `ledger_full` (unresolvable) |
| 10 | otherwise | ALLOW (`clear`) |

Rows 2 and 3 read only the table, the call and the consent records, never the party registry
(registry independent, J6-02; Lean `hard_stop_registry_independent`). The floor class (row 2)
is unwaivable: no authority, consent or registry state lets it through
(`floor_always_denies`). Compensation never substitutes for prior consent on an irreparable
effect (J5-05): remedies are not an input.

## 5. Hard-stop alerts

Every row 2 or row 3 refusal emits one alert with a fresh, strictly increasing sequence number
to the alert sink. Nothing deduplicates, aggregates, samples or rate limits these alerts, and a
sink must not either. A sink failure does not change the verdict (it is DENY) and is reported
in the outcome (`alert = Err(..)`) for the caller to surface.

## 6. Facilitation chains (J7-25)

A composition is a sequence of tags. The ledger records, per session, every call the floor
allowed (tags, identified third parties, time). A call whose tags contain a composition's last
step completes it if the earlier steps occur in order among the session's entries in
`(now - window_ms, now]`:

- `bind = subject`: every step affected the same identified third party, who is the one
  affected;
- `bind = session`: any entries; the affected parties are the third parties of the matched
  entries and of the current call (none: the case is unresolvable).

The floor clock never goes backwards (high-water mark). Entries leave only when older than the
widest window. A session holds at most 4096 entries and the ledger 4096 sessions; when full,
nothing is evicted and calls DEFER (`ledger_full`), so padding cannot push a step out of the
window. Calls the floor did not allow are not recorded. Calls the floor allowed but the core
refused are recorded (conservative: more DEFERs, never fewer).

## 7. DEFER resolvers (E38)

Every DEFER carries a case: the **parties** (the principal, identified third parties, claim
holders) and, per party, the **arbiters** it appointed strictly before the case opened. An
appointment naming the operator or another party, or made by a non-party, is dropped.

- A vote counts for a side if it is by that party, or by one of that party's arbiters. The
  operator is never an arbiter; an operator vote counts only for the operator's own side when
  the operator is itself a party.
- Any counted REJECT resolves to DENY.
- A case resolves to ALLOW only if it is resolvable (no unknown party, typed effect, ledger not
  full), has at least two parties, and every party's side approved
  (`resolve_allow_every_side`). Hence a party alone (`party_alone_never_resolves`) and the
  operator (`operator_never_resolves`) never resolve a conflict.
- An unresolvable case never resolves to ALLOW (`unresolvable_never_allows`); it changes only
  by a new evaluation with new evidence (a registration, a new signed table).
- A case not resolved in time is DENY, never ALLOW (`timeout_never_allows`,
  `defer_never_allow_without_resolution`).
- Resolution ALLOW only lifts the floor's objection; the core decision still applies.

## 8. Not covered here

- Wiring into the gateway/PEP live path: the floor needs a principal, an operator id, a party
  registry, consent records and a claims source, which the local gateway does not have yet.
  The seam is the PEP `evaluators` slice (`dos_pep::Request::evaluators`).
- Authentication of votes, claims, consents and registry entries: inputs are taken as verified
  (as in Formal Core v2 section 3).
- A conformance area for the floor (vectors are crate-local until the adapter gains one).
