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
3. The verifier pins a minimum version; an older table is refused (`rollback`). A pin taken
   from a verified table (`EffectTable::pin`: version and digest) also refuses a different table
   at the same version (`fork`, `verify_table_pinned`). Every floor outcome records the version
   and digest of the table it was decided under (`table_version`, `table_digest`).
4. Lookup is by the exact key `server + "/" + tool`. A server or tool that is not a valid name
   is never found. There is no case folding, trimming or Unicode normalization.
5. No model output, server hint, argument value or claimed class is an input to typing. The
   floor's input type has no field for one. A call the table does not name is **unknown** and
   gets `DEFER(unknown_effect)`, which only a new signed table can change.
6. Affected persons are read from the call's arguments named in `parties`. A declared argument
   that is missing, not a string or empty is an **unknown person**.
7. Server hints never classify a tool for the live decision. `classify_tool` (the oracle
   reference) lets `hint:readonly` make an unclassified tool a read; the gateway decides with
   `evaluate_strict`/`classify_tool_strict`, where a read needs a read verb in the tool name and
   a hint can only restrict. The conflict with the oracle-matched tests is owner item E36.1.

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

First matching row wins (`Floor::run`).

| # | Condition | Verdict |
|---|---|---|
| 1 | the table names the call and its entry has `floor = true` (whatever else is wrong with the call) | DENY `floor`, hard-stop alert |
| 2 | malformed input: empty principal, actor, action fingerprint or session, or an argument object that repeats a key at any depth | DENY `bad_input`; hard-stop alert if the table types the call `irreparable` |
| 3 | the table does not name the call | DEFER `unknown_effect` (unresolvable) |
| 4 | `irreparable`, and the principal or some declared party is unknown or has no **prior explicit** consent (kind explicit, bound to this action fingerprint, given strictly before the call's own `now_ms`) | DENY `irreparable_without_consent`, hard-stop alert |
| 5 | a veto (section 3) | DENY `veto` |
| 6 | an applicable claim that is not a veto | DEFER `claim_pending` |
| 7 | a declared party other than the principal is unknown, `unregistered`, `pending`, `challenged` or `unknown` in the registry | DEFER `affected_party_unresolved` (unresolvable) |
| 8 | an identified third party has no consent bound to this action (any kind, given at or before the call's `now_ms`) | DEFER `consent_missing` |
| 9 | the call completes a composition (section 6) | DEFER `facilitation` |
| 10 | the call is tagged and its principal's ledger share is full | DEFER `ledger_full` (unresolvable) |
| 11 | otherwise | ALLOW (`clear`) |

Rows 1, 2 and 4 read only the table, the call and the consent records, never the party registry
or the ledger (registry independent, J6-02; Lean `hard_stop_registry_independent`). Row 1 comes
before the input check so a floor effect raises its alert even on a malformed call (V4; Lean
`floor_alerts_even_malformed`, `malformed_irreparable_alerts`). The floor class is unwaivable: no
authority, consent, resolution or registry state lets it through (`floor_always_denies`).
Compensation never substitutes for prior consent on an irreparable effect (J5-05): remedies are
not an input. Consent time is judged against the call's own `now_ms`, never a clock shared with
other callers (V3).

A DEFER at rows 6 to 8 first checks the ledger: if the call also completes a composition, the
case names every party the composition affects too, so resolving it asks them (V2; Lean
`early_defer_names_chain_parties`).

## 5. Hard-stop alerts

Every row 1 or row 4 refusal, and every row 2 refusal of an irreparable call, emits one alert
with a fresh, strictly increasing sequence number to the alert sink. Nothing deduplicates,
aggregates, samples or rate limits these alerts, and a sink must not either. A sink failure does
not change the verdict (it is DENY) and is reported in the outcome (`alert = Err(..)`) for the
caller to surface.

## 6. Facilitation chains (J7-25)

A composition is a sequence of tags. The ledger records every tagged call the floor allowed
(principal, session, tags, identified third parties, time), including calls allowed after a
resolution. A call whose tags contain a composition's last step completes it if the earlier
steps occur in order, earliest first, among the matching entries in `(now - window_ms, now]`:

- `bind = subject`: the entries that affected one identified third party of the call, **across
  every session and every principal** (V5: splitting a chain over sessions or callers does not
  hide it); that person is the one affected;
- `bind = session`: the entries of the call's session; the affected parties are the third
  parties of the matched entries and of the current call (none: the case is unresolvable).

Clocks: each principal has its own high-water clock (a call's time never goes below it). Every
check prunes, for every principal, the entries older than the widest window on **that
principal's** clock, so expired sessions never accumulate (V1) and one caller's fast clock does
not expire another caller's history (V3).

Cap: a principal holds at most 4096 live entries. When its share is full, nothing is evicted and
its tagged calls DEFER (`ledger_full`), so padding cannot push a step out of the window. Untagged
calls never DEFER for a full ledger, and one principal cannot fill another's share (V1; Lean
`other_principals_cannot_fill`, `untagged_never_full`). Calls the floor did not allow are not
recorded. Calls the floor allowed but the core refused are recorded (conservative: more DEFERs,
never fewer).

## 7. DEFER resolvers (E38)

Every DEFER carries a case bound to the call's action fingerprint: the **parties** (the
principal, identified third parties, claim holders, parties a completed composition affects)
and, per party, the **arbiters** it appointed strictly before the case opened. An appointment
naming the operator or another party, or made by a non-party, is dropped. An arbiter appointed
by several parties counts for the first appointment only (earliest time, then party id; owner
item E38.4).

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
- `Floor::decide_resolved(input, case, votes)`: a case for another action fingerprint is DENY
  `bad_input`; DENY is `rejected`; pending stays DEFER `awaiting_resolution`. A resolution to
  ALLOW **re-runs every row** with the case's parties as agreed (V2): their pending claims and
  missing consents are covered, but the floor row, the irreparable row (a resolution is not
  consent, `resolved_never_lifts_irreparable`), vetoes, unresolved parties and the ledger are
  checked again. A composition whose parties are not all among the case's parties opens a new
  DEFER naming them (`resolved_reruns_facilitation`). The allowed call enters the ledger.
- Resolution ALLOW only lifts the floor's objection; the core decision still applies.

## 8. Formal coverage and limits

`formal/core-v2/VetoFloor.lean` models rows 1 to 11 in the order above, the ledger as the list
of live entries (composition matching, session and subject keys, the per-principal cap,
recording after ALLOW) and `decide_resolved`. It does **not** model: pruning and the per-principal
clocks (the model takes the ledger after pruning), the strict input parser and duplicate-key
check (row 2 is a boolean input), signatures, table pins, and the first-appointment arbiter rule
(the model lets such an arbiter count for each side, which is weaker; every resolver theorem
holds for it). Those are covered by Rust tests only (`tests/veto_fixes.rs`, `tests/rv_veto.rs`,
`tests/floor.rs`).

Not covered here:

- Wiring into the gateway/PEP live path: the floor needs a principal, an operator id, a party
  registry, consent records and a claims source, which the local gateway does not have yet.
  The seam is the PEP `evaluators` slice (`dos_pep::Request::evaluators`).
- Authentication of votes, claims, consents and registry entries: inputs are taken as verified
  (as in Formal Core v2 section 3).
- A conformance area for the floor (vectors are crate-local until the adapter gains one).