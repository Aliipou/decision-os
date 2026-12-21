# Escalation: decisions only Ali can make

Raised under CLAUDE.md "Stop and ask Ali". Nothing here is worked around; each item
waits for a decision.

## E1 (S0, Phase 0 red team F1): every merge is an admin bypass

`main` requires one approval and a Code Owner review. Ali is the only collaborator and
the only code owner, and the agents act through Ali's `gh` identity. A PR author
cannot approve their own PR, so every merge needs the admin bypass, and the bypass
also skips required checks. The guard hook does not block `gh pr merge --admin` or
deleting branch protection through `gh api`.

Options:
1. Add a second GitHub account (a bot or a person) as the PR author for agents, so
   Ali's review is a real second look and the admin bypass is never needed.
2. Keep one account, turn on `enforce_admins` so required checks bind admins too, and
   drop the review requirement to zero (checks become the only gate).
3. Extend `.claude/hooks/guard.py` to refuse `gh pr merge --admin`, `gh api -X DELETE
   .../protection` and `gh api ... rulesets` for agent roles.

Recommended: 1 + 3. Option 2 alone makes the oracle and kit protection depend only
on CI scripts an agent can edit.

## E2 (Phase 0 red team F4): new workflows are not code-owned

`.github/workflows/oracle-*.yml`, `ae-conformance.yml` and later `conformance.yml` are
the CI that proves the oracles and the AE profile. They are not in CODEOWNERS, the
guard's frozen list or `check-protected.sh`, so a change that turns them into no-ops
is caught by nothing but review. The 13 main suites and the AE job are now required checks on
`main` (about 18 other oracle jobs are not), which stops deleting a job, not hollowing one out.

Decision: add `/.github/workflows/` to CODEOWNERS (and to the guard's frozen list) or
accept review as the only control.

## E3 (Phase 0 red team F7): the `oracle-change/*` exemption is broken both ways

`check-protected.sh` reads the branch with `git rev-parse --abbrev-ref HEAD`. In CI the
checkout is detached (`HEAD`), so a legitimate oracle fix can never pass; locally,
naming a branch `oracle-change/x` silences the check. A fix reads `GITHUB_HEAD_REF` in
CI and refuses the exemption outside CI. It is a frozen kit file.

## E4 (verifier note): a new untracked file under `.claude/` passes `check-protected.sh`

It uses `git diff`, which does not see untracked files. Committed files are caught in
CI, so the gap is local only; the hooks are the local control. Fix if wanted: add
`git ls-files --others --exclude-standard -- <kit paths>` to the check.

## E5 (sign task): Rust decisions cannot verify against oracle decisions

By design (KNOWN_GAPS DM-4, SG-9): Rust signs `decision-os/v1/<domain>\0<JCS bytes>`
with a `kid`; the oracle signs untagged `json.dumps` bytes. RUST_REWRITE Phase 2 asks
for "signatures that verify across implementations". Choose:
1. Restate the requirement as "the same verdict and fingerprint, and each
   implementation verifies its own signatures; the oracle-v1 change (Phase 1c) adds
   the domain tag and `kid` to the oracle so cross-verification holds from then on", or
2. keep a compatibility verifier for untagged oracle decisions (rejected by the
   Rust spec as a downgrade path).

Recommended: 1.

## E6 (INVARIANT_MAP.md): three design questions

1. Consent (sluicegate Layer 4): keep it in the trusted core, or make it a policy
   input whose flag comes from policy, never from the request?
2. Sovereignty flags and the v1 confidence lattice: drop from the core (proposed), or
   keep as a deny-only policy input?
3. Per-session cumulative ceilings (AE probe B1): in scope for dos-policy or not?

`spec/MODEL.md` and `spec/INVARIANT_MAP.md` are Code Owner files and need your
approval in review.

## E7 (S1, Phase 0 red team F2 + F3, verifier round 2): the agents can move or delete the oracle tag

The ruleset "oracle tags are immutable" binds everyone except the Admin role, and the
agents push as Ali, who is the admin. The verifier pushed and deleted a throwaway
`oracle-v*` tag as the agents' identity: GitHub reported "Bypassed rule violations" and
allowed both. `guard.py` also allows `git push origin oracle-v1`. And
`scripts/check-protected.sh` fails open when no `oracle-v*` tag exists ("oracle/ not
checked"), so deleting the tag silences the freeze.

Options (any of them closes it; 1 is the root cause, shared with E1):
1. A non-admin GitHub account for agents (then the ruleset binds them).
2. `guard.py` refuses any push of `refs/tags/oracle-v*` for agent roles.
3. `check-protected.sh` fails closed after Phase 0 when the tag is missing (for
   example, when `oracle/` exists and no `oracle-v*` tag is found, exit 1 unless the
   branch is the Phase 0 import).

## Owner decisions 2026-12-14

Decided by Ali on 2026-12-14. Recorded as given; each was checked against the options
already written for that item and none conflicts. E8-E16 are written on `rust/integrate`
and `design/theory-gap`, E33 on `task/trusted-path-1`; this section is the decision, not
the implementation.

- **E9:** bump wasmtime 49.0.6 (from 49.0.5) as an oracle change (option 1).
- **E5:** option 1. The requirement is the same verdict and fingerprint; each
  implementation verifies its own signatures.
- **E6:** (1) consent is decided by policy, never taken from the request; (2) the
  sovereignty flags are dropped; (3) per-session cumulative ceilings are out of scope.
- **E8:** accept the fail-closed divergence.
- **E11:** accept the fail-closed divergences.
- **E12:** accept the fail-closed divergences (this rules out option 3, "do not diverge";
  supersession versus editing the vectors, and sub-questions (a) and (b), are not decided
  here).
- **E10:** the audit anchor lives on a separate host (E-A1); one canonical log path (E-A2);
  compat mode (`--python-compat`) is for migration only (E-A3).
- **E15:** `verify_chain` is owned-only.
- **E16:** adopt `not_before` and a depth counter.
- **E33:** option 1. The two legacy tests (`crates/dos-gateway/tests/wire.rs`,
  `crates/dos-cli/tests/e2e.rs`) may be changed so that MCP defaults to the trusted path.
- **Consent:** a delegator of the actor may not consent for it.
- **T1:** machines never deceive.
- **T2:** confiscation only as a typed remedy, by an arbiter.
- **T3:** block or refuse, never retaliate.
- **T4:** no ownership of persons.
- **T5:** individual rights need unanimity.
- **T6:** no opt-out delegation.
- **T7:** consent is always revocable; settlement terms apply.
- **T8:** justice is non-violation.

Not decided here and still open: E1-E4 and E7 (the kit fixes are a separate PR; a
non-admin agent account is still the root fix), E12's mechanism, E13 follow-ups, E14's Lean
gap, and the E17/E18 items on the task branches.

## E8 (PR #2, executor): Rust drops client lines the oracle forwards raw

`dos-exec` drops any client line that is not strict JSON (duplicate keys, NaN, lone
surrogates). The oracle forwards such lines to the upstream unparsed. Reason for the
deviation: a lenient upstream parser could read a tool call the gateway never saw
(parser differential). Rust refuses; the oracle fails open.

Needs: your acceptance of the deviation, then a disagreement vector (new file, with
`oracle_expected`) before merge. Recommended: accept. Fail closed is the point.

## E9 (PR #2, supply chain): RUSTSEC-2026-0573 in `wasmtime 49.0.5` (oracle)

`cargo-deny` fails on the advisory. The only path is `authgate-kernel` (frozen under
`oracle/`), so agents cannot bump it or add an ignore. The wasmtime fix is in
49.0.6, 48.0.9 and 50.0.2.

Options:
1. Oracle change: bump to `wasmtime >= 49.0.6` (a new oracle tag, Phase 1c style).
2. A time-boxed `ignore` for the advisory in `deny.toml` with an expiry date.
3. Scope the supply-chain job to the Rust crates and keep oracles out of it.

Recommended: 1 if the oracle's tests pass on 49.0.6, else 2 with a 30-day expiry.

## E10 (dos-audit red team 2): S0 found and fixed, three decisions for Ali (E-A1, E-A2, E-A3)

Raised 2026-11-27 from `findings/audit-redteam2.md` (independent red team, 34 tests).

**R2-1 (S0), fixed:** `append` re-read only the last line and overwrote the anchor, so an attacker who could write the log could delete the last entries (or wipe the file) and the next normal append hid it; strict verification with the anchor then passed. Fix: the sink checks the log against the anchor before every append (truncated, wiped, replaced or forged logs are refused; a log longer than the anchor must verify in full with the sink's own key), chains the last line to its predecessor, and rolls the entry back if the anchor cannot be published. Permanent tests: `h01*`, `h02`, `h05*`, `h06*`. No decision needed unless you disagree with the fix.

Open decisions (accepted limits, their tests are `#[ignore]` with this reference, not deleted):

- **E-A1:** a key holder or file-level attacker who rolls back log AND anchor together to an older matching pair, or substitutes a log and anchor from another log under the same key, is undetectable with the file anchor (a02b, a03b, h04). Only an external anchor (WORM store, another host, a transparency log) closes it. Decide where the anchor goes before production. Also: an empty log without an anchor (never used, or wiped with the anchor deleted) cannot be told apart; verification with an anchor file now fails closed (`anchor_missing`).
- **E-A2:** two paths to one log through a hard link get two lock files and can fork the chain (h07). Closing it needs file identity (`unsafe` or a new dependency); `dos-audit` has no `unsafe`. Operators must use one canonical path.
- **E-A3:** `--python-compat` accepts unsigned oracle logs by design, so without an anchor a keyless forged oracle-format log passes that mode (a04, CLI part). The sink refuses to extend such a log unless `adopt_unanchored(true)` is set, and after the first Rust append all writers must be Rust (the sink verifies everything after the anchor as signed).

## E11 (red team of dos-install and dos-decision, 2026-11-28): findings where Rust matches the oracle

Fresh red-team rounds are on branches `review/rt-install` (c1f336d) and `review/rt-decision`
(80a95ad); findings are in `findings/install-redteam.md` and `findings/decision-redteam.md`.
Their failing repro tests are NOT merged into `rust/integrate` (they would turn CI red, and
CLAUDE.md forbids skipping them). Rust-only findings are being fixed; the ones below behave the
same in the frozen oracle, so fixing them is a deliberate divergence that needs your decision.

| id | sev | finding | recommendation |
|---|---|---|---|
| RT-INSTALL-1 | S1 | "Already wrapped" looks only at `args`: `command:"evil"` with Rust-shaped args is skipped, reported protected, and launches ungated. | Check `command` too (the Rust binary path or the Python module launcher). |
| RT-INSTALL-2 | S1 | Any args containing the python module, `mcp-proxy` and `--` count as already wrapped. | Match the exact argv shape. |
| RT-INSTALL-3 | S2 | Uninstall of such a lookalike rewrites `command` to whatever follows the first `--`. | Follows from RT-INSTALL-2. |
| RT-INSTALL-5 | S2 | Any `url` key, even `null`, makes a stdio server "remote" and it is never wrapped. | Require a non-empty string `url`. |
| RT-INSTALL-6 | S2 | Duplicate server keys: the earlier entry is silently dropped on rewrite. | Refuse a config with duplicate keys. |
| RT-INSTALL-7 | S2 | Non-server numbers are rewritten through f64 (`1.00000000000000000001` becomes `1.0`). | Keep number lexemes unchanged. |
| RT-DEC-01 | S2 | toml_edit parses TOML 1.1; the oracle's tomllib is 1.0. A policy with `"\x73trict"` or a multi-line inline table loads in Rust, not in the oracle. | Reject 1.1-only syntax to match 1.0 (this is also open item 5 of PR #2). |
| RT-DEC-03 | S1 | A deny rule `args.path = "/etc/*"` does not match `path = ["/etc/passwd"]`: non-string values are matched as JSON text, so the call falls through to the profile, which allows read tools. | Match each string inside arrays and objects, and match deny rules against every string leaf. |
| RT-DEC-04 | S3 | `learned_key` joins fields with an unescaped `\|`: a choice for server `fs\|m` also applies to client `c\|fs` with server `m`. | Length-prefix or escape the fields (changes the learned-file format). |

Fixed in Rust already or in progress: RT-INSTALL-4 (restore path escaping home/backups, branch
`fix/install`), RT-DEC-02 (quadratic `normalize_path`). I could not run the oracle (no working
Python here), so "matches the oracle" is from reading its rules and the vectors; please confirm.

## Resolutions recorded 2026-11-28

On 2026-11-28 the owner replied "solve all open" after E8 and E11 were written up. That is
recorded here as acceptance of the recommendations in those two entries only:

- **E8 accepted:** `dos-exec` keeps dropping client lines that are not strict JSON (duplicate
  keys, NaN, lone surrogates). The behaviour is pinned by `crates/dos-exec/tests/proxy.rs`
  (the NaN case and the duplicate-key case). Deliberate divergence from the oracle, fail closed.
- **E11 accepted (fix in progress):** the recommendations for RT-INSTALL-1/2/3/5/6/7 and
  RT-DEC-01/03/04 are implemented on `fix/install` and `fix/decision`, merged here only when
  their repro tests pass. RT-INSTALL-4 and RT-DEC-02 were Rust-only and are already fixed.

Not covered by that reply and still open: E1-E7, E9 (RUSTSEC-2026-0573 in the frozen oracle),
E10 (audit anchor, hard-link and --python-compat limits).

## E12 (dos-install fixes for E11): six old vectors encode the behaviour being fixed

Branch `fix/install` (90a0434) fixes RT-INSTALL-1/2/3/5/6/7 and all 12 red-team repros pass,
with 18 unit and 4 property tests. It is NOT merged into `rust/integrate`: the vector replay
`every_install_vector_matches_byte_for_byte` fails with 16 step failures, all from six
existing vectors that expect the old (oracle) behaviour:

`json-wrapped-without-original-command`, `codex-wrapped-without-original-command`,
`json-duplicate-keys`, `json-duplicate-keys-app-edit`, `json-numbers-python-format`,
`json-remote-entries-untouched` (its `n` entry has `"url": null`).

CLAUDE.md and spec/CONFORMANCE.md forbid editing existing vectors ("a wrong expected value is
a spec change, not an edit"). Seven new vectors with `gap`, `divergence` and `oracle_expected`
are already on the branch and pass. Choose one:

1. **Supersession (recommended):** a spec change adding an optional `supersedes: ["<old name>"]`
   field to a vector. The Rust replay and the runner skip a superseded vector only for
   non-oracle adapters; the oracle adapter keeps checking the old file unchanged. No
   existing vector is edited; every skipped case is covered by a named new vector.
2. **Edit the six vectors** to carry `oracle_expected` for the old behaviour and the new
   `expected`. Smallest change, but it edits existing vector files.
3. **Do not diverge** on these six: revert those fixes and accept the oracle behaviour
   (leaves RT-INSTALL-1/2 open at S1).

Also decide: (a) exponent numbers keep digits but serde_json writes `1E5` as `1e+5`; (b)
uninstall also recognises a Rust-shaped entry by file name `decision-os` so a moved binary can
still be undone, while install and status require the exact configured binary path. The
`oracle_expected` values in the new vectors were written from the oracle source because Python
does not run on the development machine; please have the oracle adapter confirm them in CI.

## E13 (dos-pep, first implementation): three questions for the owner

`crates/dos-pep` is implemented (task/pep-impl, 27 tests: attacks 10, crash 5, props 6,
refusals 6; the refusal table covers 55 mutations over 30 of 31 refusal codes). Open:

1. **Audit entries (U-AUDIT).** The design says exactly one audit entry per call; the
   implementation writes an intent entry and an outcome entry on the executing path
   (approach B), so a crash between them leaves a recorded intent with an unknown
   outcome (`unknown_outcomes`). Please confirm this reading of U-AUDIT or ask for one entry.
2. **Fingerprint.** `dos_core::fingerprint` is still a stub, so dos-pep carries a private
   copy (`crates/dos-pep/src/fingerprint.rs`). The oracle cross-check could not run
   (no Python on the development machine). Decide whether the fingerprint moves into
   dos-core with a conformance area, and have CI run the oracle cross-check.
3. **Clock ratchet.** Any in-range `now` raises the high-water mark, so an absurd future
   `now` from the host expires every decision until restart. `now` must come from the host
   clock; decide whether the PEP should also bound how far one step can advance it.

Not done in this round: conformance vectors and adapter for the `executor` area, Kani and
fuzz targets for dos-pep, and a red-team and verifier round. The sqlite and file spent
stores are not exercised by dos-pep's own tests (an in-memory fake is used); the
store crates have their own tests.

## E14 (red team of dos-pep, RT-PEP-01, S2): a signed LIMIT is lost when met with a live CONTAIN

Found on `review/rt-pep` (730b08f, findings/pep-redteam.md). A decision signed with a LIMIT
verdict (the call may run only in redacted/limited form) met with a live CONTAIN from an
evaluator becomes CONTAIN, and the raw, unlimited payload then runs. `spec/verdict.md`
documents this as a non-claim (the lattice meet keeps only the strictest verdict, not each
input's obligation), so this is a design question, not a coding error.

Options: (1) the PEP enforces the obligation of every input verdict, not just the final one
(recommended: a LIMIT that was granted and signed must never be silently dropped); (2) keep
the non-claim and make CONTAIN's own handler apply the stricter of all limits; (3) leave as is
and document it in the threat model. Its repro test
`rt_fail_signed_limit_obligation_survives_live_contain` stays failing on the review branch
until you choose. Fixes for the other six findings (RT-GW-01..05, RT-PEP-03) are on
`fix/pep-gateway`.

## E15 (task/owner-domain): OWNER-DOMAIN is implemented but not merged; when does `verify_chain` become owned-only?

`task/owner-domain` (a56b067, local) adds `verify_chain_owned`: a trust anchor carries a
human or machine owner kind and a resource domain, and a chain is valid only if the anchor
is human and its domain covers every root resource. It maps SPEC-v2 I6 (no ownerless
machine) and I7 (no machine dominion over a human). `verify_chain` is unchanged, so a caller
who does not switch keeps the unscoped behaviour.

Open: (1) when `verify_chain` becomes owned-only (recommended: now, while there are no
external users); (2) the Lean theorem `owned_chain_within_domain` is not written (no Lean on
the development machine, CI is the first check); (3) no red-team or verifier round yet.

## E16 (APS interop): adopt two facets from APS section 4.2, `not_before` and a depth counter

Source: the APS draft-04 ordering sent by its author (seven facets). Of the seven, five
already have a home here or belong in policy. Two differ from the core and are cheap:

1. **Time as an interval.** Add `not_before_ms`. Child interval inside parent interval
   (`c.not_before >= p.not_before`, `c.expires <= p.expires`); every link must satisfy
   `not_before <= now < expires`. Today only expiry exists (U-EXPIRY).
2. **Depth as a counter.** Add `remaining` (0..255). Each delegation step needs
   `parent.remaining >= 1` and `child.remaining <= parent.remaining - 1`; keep
   `MAX_CHAIN_LEN` as a hard backstop. Today depth is only the fixed cap of 16 (U-CHAIN).

Not adopted: spend, reputation and reversibility are runtime or policy state, not part of
the trusted core; scope and rights are already proved; values (reverse inclusion) is the
same shape as a veto and needs nothing new.

Cost: a signed-capability format change (`v` bump, two members), new vectors, two Lean
lemmas next to `expiry_narrows`/`epoch_narrows`, two Kani harnesses, a red-team round.
This changes U-EXPIRY and U-CHAIN, so it needs the owner's approval before any code
(CLAUDE.md). Recommendation: approve both, implement as one task after E14 and E9.

## Update 2026-11-29 (closing round)

- **E14: fixed, option 1** (9b92e58, merged). The PEP refuses with `limit_without_payload` when
  any input (signed verdict, authority or an evaluator) is LIMIT and no minimized payload is
  signed. `rt_fail_signed_limit_obligation_survives_live_contain` passes. The property
  test `effect_runs_only_if_every_input_permits` got the same condition in its model (it
  refuses more, no assertion removed). Open: the Lean composition model does not state the
  per-input obligation.
- **E15: partly closed.** `task/owner-domain` is merged. `owned_chain_within_domain`,
  `machine_anchor_refused`, `empty_domain_refused` and `unknown_anchor_refused` are in
  `formal/authority/Authority.lean` (Lean 4.36.0, no `sorry`, axioms propext and Quot.sound
  only; dropping any of the three guards makes the file fail). Still open: the owner's choice
  to make `verify_chain` owned-only, and a red-team and verifier round.
- **E9: not changed.** A time-boxed ignore needs the owner (it weakens a security gate). Prepared, untracked
  and unwired: `conformance/oracle-locks/sluicegate-deny.toml` (the oracle's policy plus the
  ignore, expiry 2026-12-29) and `scripts/check-oracle-lock-expiry.sh`. To adopt it, point the
  `supply-chain` job in `oracle-sluicegate-ci.yml` at that file and add `--ignore RUSTSEC-2026-0573`
  to its `cargo audit` step.

## E17-LOCK (PR #6 CI, 2026-12-14): Windows race in the oracle's cross-process file lock

`tests/gateway/test_engine.py::test_audit_chain_holds_across_processes` failed once on
`Gateway on windows-latest` (run 49290387461, attempt 1) and passed on rerun (attempt 2). Other
branches pass it; PR #6 does not touch Python. It is a flake, not a regression, but the cause is a
real bug in `oracle/decision-os-min/decision_os_min/gateway/locking.py`, `file_lock`:

```python
fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
if os.name == "nt":
    if os.fstat(fd).st_size == 0:
        os.write(fd, b"\0")   # line 48: PermissionError [Errno 13]
```

Two processes open a new lock file. B sees size 0; A then writes its byte and locks byte 0; B's
`os.write` lands on a byte another process has locked, and Windows refuses it with
ERROR_LOCK_VIOLATION (Python: `PermissionError` errno 13). The child gateway dies in
`Gateway.__init__` (`spent.lock`) and the test sees a non-zero exit. Both steps were reproduced
locally (Python 3.13, Windows 10): a forced interleaving gives that exact error, and a lock on
byte 0 of an empty file still excludes a second process, so the padding write is unnecessary
("msvcrt needs at least one byte" is wrong: `LockFile` may lock past end of file).

Fix (one line, oracle only): delete the `st_size == 0` / `os.write` padding and keep the `lseek(0)`.
Agents may not edit `oracle/`, so this needs an `oracle-change/*` PR and your review. Until then
the race can fail any Windows run that starts several gateways at once on a fresh home.

**Resolved 2026-12-15:** the owner approved the fix; PR #30 (`oracle-change/e17-lock-padding`) removed the padding write and is merged into main and rust/integrate. Renamed from E17 because PR #26 also uses E17.

Status 2026-11-27: Ali accepted E1 and E7 for Phase 0 and authorized the merge of PR #1
(merge commit 353008e) and the `oracle-v0` tag. Both stay open as risks until a
non-admin agent account exists.

## E35 (PR #25, TD3 review F3): no grant plus a missing proxy, DENY or DEFER? DECIDED 2026-12-14

Numbered E35 because other open branches already use E17 to E34.

The spec of PR #25 (`spec/core-v2-decisive.md`) contradicted itself. TD3.2 said a known absence
("no grant, no machine owner") "stays `DENY(no_grant)`". The TD3.3 order table checked missing
binding proxies (row 3) before the core's no-grant check (row 4), so a request with no grant and
one missing proxy got `DEFER(effects_unattested)` and an `attest` ask. Review evidence:
`F_nogrant.lean` (`decideP db0 {ev0 with effects := none} {} {a0.request with chain := []}` was
`DEFER`, not `DENY(no_grant)`).

Options:
1. TD3.2 wins: check "no grant" (decidable from the request and the fact base alone) right after
   the hard deny and before every evidence check (stale sources, missing proxies).
2. TD3.3 wins: keep the order and change the TD3.2 prose. A request with no grant and a missing
   proxy is then DEFER, which escalates and asks for evidence.

Recommended: 1. With no grant the outcome can never be ALLOW, whatever evidence arrives. Asking
for evidence is pointless, it tells the asker which evidence is missing, and it turns a refusal
into an escalation.

**Decided by the owner on 2026-12-14: option 1.** Done in PR #25: `NoGrantR` (the chain is empty,
its leaf is not issued to the actor, or a link is not a stored grant over the requested
resource) is row 2 of the TD3.3 order in `decideP`. Theorems `td3_no_grant_denied` (DENY under
any evidence and any model output, unless a hard deny applies) and `td3_no_grant_sound` (no
bound action of such a request is ALLOWed by the core, so the early check refuses nothing the
core would allow). Vector: `v_td3_no_grant_before_gap`. `decideP_allow_iff` keeps its statement.
Grant problems that need evidence to see (expired at the kernel clock, op class or purpose not
covered, amount over the limit) still come after the evidence checks, because they cannot be
decided without it.

## E17 (task/safety): four deliberate divergences from the oracle, from the theory audit

Raised 2026-12-05. Branch `task/safety`, design `design/safety.md`. Each fixes a place where
parity with the oracle was wrong under the theory (no deception may change a decision; the
verifier is consulted first; self-modification never weakens it). Needs the owner's
acceptance; behaviour is pinned by tests, nothing is hidden.

1. **`readOnlyHint` no longer loosens a live decision (oracle: it makes an unclassified tool
   `read`, which the balanced profile allows).** A server's description of itself is untrusted.
   The gateway engine now passes hints through `GatewayPolicy::admitted_hints`, which drops
   `hint:readonly` unless the server is named in the new policy key `trust_annotations`
   (default empty); `hint:destructive` still tightens. The pure `classify_tool`, `evaluate`
   and `authority_verdict` are unchanged, so every existing policy vector still passes and no
   vector is superseded. Owner question: should the pure functions (and the vectors, via
   `supersedes`) also change? That needs supersession support in
   `crates/dos-decision/tests/policy_vectors.rs`, an existing test file this task may not edit.
2. **Self-protection (oracle: none).** Non-overridable denial of any call naming the gateway
   home or the wrapped client configs; shell text best effort; home 0700 and refusal to start
   if group or other writable (Unix). See `docs/SELF-PROTECTION.md` for the honest limit.
3. **Complete method gating (oracle: only `tools/call` and `resources/read`).** Closed method
   table in both directions; unknown methods and non-JSON, non-strict or scalar server lines
   are dropped and audited; `prompts/get`, `resources/subscribe`, `completion/complete`,
   `logging/setLevel`, `tasks/*` go through the engine; `sampling/createMessage` and
   `elicitation/create` from a server are denied unless a policy rule explicitly allows them
   (no profile, learned choice or observe mode can). `roots/list` and `ping` from the server
   stay relayed (a test pins the roots flow). Side effect: `completion/complete` and
   `tasks/result` are unclassified names, so the balanced profile asks; add an allow rule if
   that is too noisy. Extends E8 (strict JSON now applies to the server side too).
4. **Observe mode has an end (oracle: indefinite).** `mode = "observe"` needs
   `observe_until = "YYYY-MM-DD"`, not past, at most 30 days ahead, or the policy is refused
   (deny-all, `load_policy` error). Mid-run expiry falls back to enforcing. The startup
   banner and every audit `reason` say `ENFORCEMENT OFF`. The pure parser only validates the
   date shape (so existing parse vectors hold); the clock check lives in the gateway. The
   conformance PDP (`authority_verdict`) keeps its oracle observe behaviour and is not used by
   the gateway. The existing test `corrupt_learned_file_still_asks_where_the_policy_asks_and_ignores_observe
   (fixes.rs, unchanged) now passes because a bare `mode = "observe"` is refused outright;
   the same case with a live window is pinned in the new `tests/safety_wire.rs`.

Open: the Unix-only permission test could not run on the Windows development machine (CI is
the first run); unknown-method drops replace silent relay, so a client using a method newer
than the table (a future MCP revision) is refused until the table is extended.

Update 2026-12-14: two red-team rounds on self-protection are closed (status/safety.md). New
behaviour the owner should know about: on POSIX hosts a value with `\` is also checked as a
Windows path (a Windows server or SMB mount behind the gateway would read it that way); on NT
`X:name` on another drive, three or more leading separators and shell wildcards that could
match the home are refused. All fail closed, so some legitimate arguments are refused. The
supply-chain checks on PR #16 still fail on the oracle-lock wasmtime advisories (E9, fixed by
PRs #4 and #6, not here).

## E18 (task/safety): a pre-existing red-team test is timing-flaky on Windows, so the gate cannot pass

Raised 2026-12-06. `crates/dos-gateway/tests/redteam_gateway.rs`
`rt_fail_one_approval_releases_one_call` (and sometimes `rt_fail_ask_flood_must_not_starve_allowed_calls`)
fails when the whole test binary runs in parallel on a loaded machine. It also fails on the
untouched base `origin/rust/integrate` 7c82417: 5 of 6 full-binary runs failed there
(`assertion failed: dos_ui::approvals::resolve(&dir, id, true).is_some()` at line 109). Run alone,
it passed 5 of 5 on both base and `task/safety`. Neither `dos-ui/src/approvals.rs` nor
`dos-gateway/src/approvals.rs` is changed by `task/safety`. Likely cause: on Windows a reader and
the atomic rename of the approval record race (sharing violation), so `resolve` or the waiter's
poll sees no record. The test may not be edited, and fixing the approval store is outside this
task, so `dos-gate.ps1` stays red for `dos-gateway`. Owner decision: fix the approval store's
Windows race in its own task, or accept a retry in the gate.

## E19 (task/safety, PR #16 review F8): observe never lifts a deny; two existing tests changed (owner-decided spec)

Recorded 2026-12-15. Not an open question: the owner decided it. The coordinator's instruction
for the PR #16 review fixes reads: "observe mode lifts an explicit policy deny: owner rule (also
stated in PR #17 'observe never lifts a deny'): observe may only turn Ask/would-allow outcomes
into logged allows; an explicit deny rule stays Deny. Update the author's test
observe_mode_runs_with_a_window... ONLY if it asserts the opposite; record that test edit and
why in ESCALATION.md as an owner-decided spec". `PolicyEngine::decide` now lifts only `Ask` in
observe mode; every `Deny` (explicit rule, learned "always deny", profile) stays a `Deny`. The
reviewer's `tests/rv16_observe_deny.rs` pins it.

Two existing tests asserted the opposite and were changed. Both edits follow from the owner rule
and nothing else:

1. `crates/dos-gateway/tests/safety_wire.rs`
   `observe_mode_runs_with_a_window_and_every_audit_entry_says_enforcement_is_off` (the test the
   instruction names): it asserted that `delete_everything`, denied by an explicit rule, ran in
   observe mode. Now it asserts that call is blocked and that `read_file` (which the policy
   would Ask about) runs. The banner and audit-marker assertions are unchanged.
2. `crates/dos-gateway/tests/redteam_safety2_observe.rs` `window_edges_at_runtime` (red team
   round 2, not named in the instruction, but it fails under the same owner rule): it probed the
   window edges with a `deny` rule ("deny becomes allow"). Its fixture rule is now `ask`, so the
   same four assertions (day 0 and +30 observe, -1 enforce, +31 refused) test the window edges
   without asserting that observe lifts a deny. Flagged here because the instruction named only
   the first test: if the owner wants this one kept as it was, the owner rule and it cannot both
   hold.

Not changed: `static_decision` (used only to hide tools from `tools/list`) still answers Allow
while observing, and `hide_denied_tools` is off while observing, so tool hiding is unchanged.
`tests/safety_untested.rs` `observe_window_on_the_static_path` pins that and still passes. No
call runs on the static answer; `decide` governs every call.

## E20 (task/safety, PR #16 round 4, R4): an existing test may depend on `C:\tmp` on Windows CI

**Status: DECIDED (owner, 2026-12-17): option (a).** The round-5 reviewer concluded the code is
right (R4 keeps cwd when a directory argument does not exist, which is the fail-closed
reading) and the test is what is fragile: it should use `std::env::temp_dir()`, which exists on
every host. The owner approved that edit; `n4_relative_globs_read_against_path_and_cwd` now uses
`std::env::temp_dir()` in place of `/tmp` and nothing else in the test changed (separate commit
"test: E20 owner-approved, use temp_dir instead of /tmp").

Lead direction for R4: a search pattern skips the working directory only when every directory
argument is an existing directory. `crates/dos-gateway/tests/safety_fix16c.rs`
`n4_relative_globs_read_against_path_and_cwd` (round 3, mine) expects
`{"regex": ".deci.*", "dir": "/tmp"}` and `{"query": "*", "cwd": "/tmp"}` to be allowed with
`<cwd>/.decision-os` protected. On Windows `/tmp` resolves to `<drive>:\tmp`. It exists on the
dev machine, so the test passes there (full run exit 0). On a Windows host without it
(`rust-strict.yml` runs `windows-latest`; I have not checked whether that image has `C:\tmp`),
cwd is also compared and both cases would be denied, so the test would fail. The test is not
changed. Options: (a) the owner accepts editing that test to use a directory that exists
everywhere (for example `std::env::temp_dir()`); (b) keep it and see whether CI passes.
