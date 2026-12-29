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

## Consent v2 (workstream B, `ws/consent`, 2026-12-15): decisions relied on and owner items

Numbered E-B1 to E-B6 so they cannot collide with the E numbers other open branches use.
Design `design/consent.md`, spec `spec/consent-v2.md`, evidence `status/consent.md`.

Provisional decisions of the lead (2026-12-15) this work relies on. Status: PROVISIONAL, lead
decision 2026-12-15, the owner may override.

- **E37** (no punitive action; forfeiture only outside the kernel, k-of-n): a fraud finding is
  made outside the kernel by k distinct registered attestors; it voids the consent for every
  later decision; past uses are not undone (incidents for the remedy ledger).
- **E38** (DEFER never times out into ALLOW; routes to affected owners): every consent refusal
  is DEFER or DENY, never ALLOW on expiry; its asks name only the needed persons.
- **E40** (default-deny over agent-delegated effects only): `Requirement::NotNeeded` is for a
  human acting on their own domain; the gate is not a permission layer over humans.
- **E41** (no irrevocable delegation; no mode relaxes enforcement): termination at will is
  mandatory (a consent that waives revocation is an inalienable waiver, DENY); observe mode of
  the policy does not relax the consent gate.

Owner items:

- **E-B1. The executor lattice has no DEFER.** `dos_exec::Verdict` is Allow/Ask/Deny. A gate
  DEFER is returned as `Deny` with a reason starting `DEFER(<code>)` and naming who must
  consent; it is never `Ask`, because a `dos-ui` approval is not a consent record. Options:
  (1) keep, (2) add a `Defer` verdict to `dos-exec` that routes asks per E38. Recommended: 2,
  as its own task (it changes the executor's seam).
- **E-B2. Capacity is enforced now (owner decision O2 in `spec/core-v2-decisive.md` said
  "authenticated human now, a capacity claim later").** This work requires an identity
  provider's capacity attestation (human, adult, no guardianship) at consent time and at
  decision time. Recommended: accept; it only refuses more.
- **E-B3. Inalienable class at mint time.** The gate refuses every use of an action in the
  inalienable class and every consent touching it, even signed. `dos-authority` still mints a
  capability over such a resource (it is just never usable through the gate). Recommended: a
  mint-time refusal in workstream A or D, using `dos_consent::RightClass` from the attested
  effect typing.
- **E-B4. Enabling the gate in the shipped gateway.** `build_proxy_with_consent` and
  `MemoryConsent` exist; the CLI does not call them, because there is no durable consent
  service and no attested requirement source (workstreams C and F). Recommended: enable when C
  (effect typing) lands; until then the owner may configure a `RequirementTable`.
- **E-B5. Conflict with `design/theory-gap.md` (line 376):** it allows the plain-language
  rendering of what a human approves to use a model. Consent v2 forbids it: the rendering is a
  deterministic kernel function of the canonical request, the typed manifest and the terms
  (WYSIWYS). A model may still write an explanation shown elsewhere, never inside what is
  signed. Recommended: amend theory-gap.
- **E-B6. Semantic part is an assumption (D3).** Real free will, real understanding and the
  real absence of coercion are not decided; the proxies and the duress and fraud remedies are
  the design. Recorded for the assumptions register (workstream H).
- **E-B7. DECIDED (owner, 2026-12-17): option 2, waiver before stale.** Applied in fb018b3
  (gate.rs, Lean `decideN`, `cv2_stale_defers`, `cv2_inalienable_record_denied`, design
  table) and 0429817 (vectors `stale_with_waiver`, `corrupt_revocation_and_other_waiver`,
  `other_waiver_scanned_before_corrupt_revocation` and Lean `v_cv2_waiver_before_stale`, was
  `v_cv2_stale_before_waiver`, now DENY). Scan-order fix kept. Original item:
  A verified waiver before a stale source? (review round 1, 2026-12-16.) The
  fix round found the gate (7e6501f) was scan-order dependent: with one needed person's record
  corrupt (an unverifiable revocation, DEFER(consent_sources_stale)) and another needed
  person's verified, bound waiver of an inalienable right (DENY), the verdict depended on
  which person was read first. Fixed in the design order (row 4 stale before row 5 signed
  waiver, Lean `decideN`): every record is read first, then stale wins; pinned by vectors
  `stale_with_waiver`, `corrupt_revocation_and_other_waiver`,
  `other_waiver_scanned_before_corrupt_revocation` and Lean `v_cv2_stale_before_waiver`.
  An earlier fix attempt instead put the verified waiver first (DENY even when a source is
  stale). That changes the design table, the Lean `decideN` order and two theorem statements
  (`cv2_stale_defers` gains the hypothesis "no needed person signed a waiver";
  `cv2_inalienable_record_denied` drops `W.current = true`), so it is not done. Options:
  (1) keep stale first (DEFER: the waiver still denies once the source is repaired);
  (2) waiver first (DENY at once; a corrupt record elsewhere cannot delay it). Both refuse;
  neither can ALLOW. Recommended: 2 (a verified waiver is decisive whatever else is
  unreadable), as a Lean and design change approved by the owner.
- **E-B8. DECIDED (owner, 2026-12-17): option 1.** `clippy::indexing_slicing` added to the
  allow list of `rv_render_fields.rs` (a177f30, lint only); clippy for dos-consent now runs on
  `--all-targets`. Original item: A reviewer test fails the clippy gate. `crates/dos-consent/tests/rv_render_fields.rs`
  is committed unchanged (rustfmt only) and passes, but `clippy --all-targets -D warnings`
  fails on it: 11 `clippy::indexing_slicing` errors (`m.risks[0]...`), because its
  `#![allow(...)]` omits that lint (the gateway reviewer file lists it). The rule forbids
  editing it. Options: (1) the lead or owner approves adding `clippy::indexing_slicing` to
  its allow list (lint only, no assertion changes); (2) the reviewer rewrites it. Until then
  clippy for dos-consent is run on `--lib --test consent_props --test gate_vectors`.
- **E-B9. Residuals of review round 2 (F1-F3, 2026-12-17).** Fixed in 6f14a3b: the shared
  use log, the durable high-water mark and receipt log, the clock window. Left for the owner:
  (1) the first clock reading after a start has no monotonic baseline (the downtime is
  unknown), so it is only range checked; an in-range far-future first reading still raises
  the persisted mark (the E13.3 problem, as in the revocation registry). (2) A legitimate
  forward step of the wall clock of more than 5 minutes (plus 0.1% of uptime) is refused
  until restart: every consent decision is DEFER until then (fail closed; audited in the
  reason). (3) The receipt log and the mark file are trusted storage: whoever can write them
  can pin the time floor or revive a mark; they need the same file permissions as the audit
  log. (4) Nothing yet wires `HighWaterClock::persistent`, `with_receipt_log` and
  `FileUseLog` into the shipped gateway (E-B4). (5) `broken`/`poisoned` are permanent per
  handle until reopened (deliberate, fail closed). Recommended: accept 2, 3, 5; decide 1
  together with E13.3.
  **DECIDED (owner delegated "make the best possible decisions", 2026-12-22):**
  (1) One rule for consent and revocation (with E13.3 and E-A6): the first reading after a
  start may raise the persisted mark by at most 400 days; a larger step is refused (DEFER,
  audited) until an owner-signed time resync, the same signed-reset mechanism as E-A6.
  Every failure stays fail closed (availability only, never a stale PERMIT).
  (2) Accepted, with an exit other than restart: the owner-signed resync from (1) clears the
  lockout. (3) Accepted: the mark and receipt files are trusted storage with audit-log file
  permissions; the installer sets them (tracked under E-B4). (4) Do E-B4 wiring as the next
  consent task, after the verifier APPROVEs round 2. (5) Accepted as designed.

## E33 (task/trusted-path-1): flipping the MCP default to the trusted path needs two existing tests changed

The trusted path (minter asks the policy, kernel signs, PEP spends on `kernel/spent.sqlite`,
signed log) is implemented and reachable with `mcp-proxy --path trusted` /
`build_proxy_with(.., GatePath::Trusted)`; `model-proxy` always uses it. The MCP default stays
`legacy`, as the parent plan says (`design/trusted-path.md` table, PR 7 "default off", flip in
PR 13). Flipping it now fails existing tests that pin the legacy entry format
(`verdict: ALLOW`, `executed: true` on one entry): `crates/dos-gateway/tests/wire.rs` (via
`build_proxy`) and `crates/dos-cli/tests/e2e.rs` (`proxy` and `mcp-proxy`). Existing test files
may not be edited, so the flip waits for you. Options:

1. Approve editing `wire.rs` and `e2e.rs` to call the legacy path explicitly (`--path legacy`)
   and flip the default in the same PR (recommended, with PR 13).
2. Keep legacy as default until PR 13 as planned.

Also found while wiring (fixed in the gateway, no decision needed unless you disagree):
`dos-pep`'s `intent` entry has a `kid` member, which `dos_audit::FileSink` reserves and refuses,
so every PEP intent on the real signed log was `audit_unavailable` (nothing could run). The
gateway's `PepSink` writes it as `decision_kid`. A cleaner fix renames it in `dos-pep` (its
audit format, design/pep.md), which is your call.
Resolved by DOS-TR-1 (PR #44): `dos-pep` writes `decision_kid`; `PepSink` now forwards unchanged.

## E-F1-1 (F1 stack model, revision 2; red-team RT-3): what counts as Audited

The stack theorem `Stack.no_unauthorized_effect` states Audited as: exactly one matching audit
entry, OR a pending record in the DURABLE reconciliation store. Revision 1's "OR a recon event"
could hold forever with an empty log (RT-3). Two options were open:

1. Liveness under fairness: the pending record is durable, it leaves the store only by becoming
   an audit entry (`pending_until_audited`), the reconcile step is always enabled and with a
   fault-free write resolves every pending record (`recon_resolves`, `eventually_audited`), and
   an audit write is reported failed only under a fault (`auditFail_needs_fault`). Under weak
   fairness of the reconciler and a sink that is eventually up (ledger A-FAIR), every effect is
   eventually audited exactly once.
2. Alarm: an unresolved pending record is a reported alarm, and Audited means "entry, or alarm
   raised", with no eventual guarantee.

**Chosen by the implementer: option 1.** Reason: it gives a theorem (eventual exactly-one entry)
instead of a reporting duty, it needs only the fairness assumption that any reconciler needs,
and the durable store is still the alarm operationally. Not chosen: requiring write-ahead only
(every effect gated on its entry). That would make Audited unconditional, but it forbids the
"effect, then the outcome write fails" path that `dos-pep/src/audit.rs::unknown_outcomes`
exists for.

Decision needed: accept option 1 (A-FAIR stays a LIMITING ledger item), or require write-ahead
only (the executor may run an effect only after its audit entry is durable; the reconciler is
then limited to outcomes, not entries).

**Revised 2026-12-22 (F1 revision 3, after red-team round 2): option 2, the ALARM reading, is
now in force.** Option 1's fairness (A-FAIR) was never formalized: `eventually_audited` only
showed that a fault-free resolving run EXISTS, and no Rust code resolves pending records
(`dos_pep::unknown_outcomes` only lists them). The theorem now claims `Audited ∨ AlarmRaised`:
exactly one audit entry, or an open alarm, i.e. a pending record in the durable reconciliation
store (`Stack.audited_or_alarm`), which survives crashes (`alarm_survives_crash`), closes only by
becoming that audit entry (`pending_until_audited`), and is visible (the store is the alarm list,
the model of `unknown_outcomes`). `eventually_audited` is renamed `resolution_possible` and is
documented as possibility, not liveness. New task **T-RECON**: a Rust reconciler that re-writes
outcomes for every intent `unknown_outcomes` lists, run on startup and periodically, with a
fairness argument; after it lands, the liveness version of E-F1-1 (option 1) returns.

Decision still needed: approve T-RECON, or accept the alarm reading as final.

## E-GU-1 (task/gate-user, 2026-12-25): complete mediation at the OS boundary, owner items

The branch adds `deploy/systemd/`, `deploy/ssh/`, `scripts/close_bypass.sh` and
`.github/workflows/gate-user.yml` (evidence in `status/gate-user.md`). No protected path was
changed: `gate-user.yml` is a new workflow, which is not in CODEOWNERS, the guard's frozen
list or `check-protected.sh` (the E2 gap). Decisions:

1. Make `gate-user` code-owned and a required check? Without that, a later change can turn
   `close_bypass.sh` or the workflow into a no-op and nothing but review notices (E2).
2. The units pin `--path trusted`, while the MCP default is still `legacy` (E33). Keep the
   pin in the shipped unit, or follow the default?
3. Revoking the tokens the agent saw before is manual and per backend; it cannot be
   automated generically. Who owns that step for the real cloud account of the earlier
   incident, and has it been done?
4. The harness adds `PerSourcePenaltyExemptList 127.0.0.1,::1` to the runner's sshd (test
   only; OpenSSH 10 otherwise resets loopback after refused sessions and later rows would
   pass for the wrong reason). Not part of the shipped sshd snippet. Accept?
5. Admin on the gate host or in the cloud account bypasses everything; this is stated in
   `docs/gate-setup.md` and MED-1. Accepted residual?

### E-GU-1 decisions (owner, 2026-12-25) and what was done

1. **Yes: code-owned and a required check.** The workflow now fails when any expected row is
   missing or not PASS (row R0 in `close_bypass.sh`, plus a separate workflow step that
   re-reads the table and needs 18 attack rows at 91 -> 91 and C1 at 91 -> 0), so zero
   attacks or a control that does not delete everything cannot pass.
   `.github/CODEOWNERS` is a kit file (`check-protected.sh`, CLAUDE.md "only Ali changes
   these, on main"), so it is NOT changed on this branch. Proposed change for the owner to
   apply on main:
   ```
   /.github/workflows/gate-user.yml @Aliipou
   /scripts/close_bypass.sh         @Aliipou
   /scripts/gate_user/              @Aliipou
   /deploy/                         @Aliipou
   ```
   Required check to add in branch protection (not touched by agents): job
   `close_bypass.sh under real systemd (ubuntu)` of workflow `gate-user`.
2. **Yes: the shipped setup keeps forcing `--path trusted`.** The MCP default is not
   changed here; that is a separate PR (T4/E33).
3. **Token revocation: NOT DONE.** Revoked on: `<owner fills in date and what was revoked>`.
   Until the owner writes DONE, the old tokens are treated as live and the incident is not
   called closed (status, docs, KNOWN_GAPS MED-1 say so).
4. **Not accepted as it was.** The setting was `PerSourcePenaltyExemptList 127.0.0.1,::1`
   in a test-only drop-in. Why it had been added: OpenSSH 10's per-source penalties
   (`PerSourcePenalties`) throttle repeated refused sessions from one source address, so
   later rows never reached the gate (first run 51838727603: "kex_exchange_identification:
   Connection reset by 127.0.0.1 port 22"). A real machine should keep the penalties, so the
   exemption is removed. The test now installs the shipped snippet unchanged (row U2 checks
   it byte for byte and that no exemption list is set) and gives each SSH row its own
   loopback source (`BindAddress=127.0.0.2x`; default `PerSourceNetBlockSize` /32). The
   "vacuous row" detection stays, so a penalized row fails.
5. **Accepted as a residual risk, on two conditions**, now written next to the risk in
   `docs/gate-setup.md`, MED-1 and `design/gate-user.md`: (a) no agent ever holds admin on
   the gate host or the cloud account; (b) the audit log is also copied to a place the gate
   host's admin cannot rewrite. (b) is OPEN: E-GU-2.

## E-GU-2 (task/gate-user, 2026-12-25): no remote append-only copy of the audit log exists

Condition (b) of E-GU-1 item 5 needs the gate's audit log, or at least its signed chain
head, copied somewhere the gate host's admin cannot rewrite. `dos-audit` has the `Anchor`
trait and only one implementation, `FileAnchor` (`crates/dos-audit/src/anchor.rs`: "Publish
to something the log's writer cannot rewrite (a WORM bucket, another host) for real
tamper-evidence"); no remote, WORM or transparency-log sink exists, and the CLI has no flag
to select one. So there is nothing to enable in the gate unit. This is the same open
decision as E10/E-A1 (production refuses a file-only anchor). Until a remote sink exists,
the residual risk "admin on the gate host" is not covered. Decision needed: which sink
(object store with object lock, a second host over SSH append-only, a transparency log), and
whether it is a release blocker for the gate deployment.

### E-GU-2 decision (owner, 2026-12-25)

Off-host audit copy: **AWS S3 Object Lock in COMPLIANCE mode** (not governance), in a
**separate AWS account with a different admin** from the gate host and the cloud account.
**Release is BLOCKED** until a test shows that the gate's admin cannot delete or overwrite
an entry (or shorten its retention). Residual, stated: closing the whole AWS account that
holds the bucket is still an escape. Design: `design/audit-s3-anchor.md` (an `S3Anchor` for
`dos_audit::Anchor`, entries plus signed heads, put-only role, MinIO object-lock test in CI as
a stand-in, real AWS as a manual owner step). Not implemented yet; condition (b) of E-GU-1
item 5 stays OPEN until it is implemented and the release-gate test passes.

## E41 (PROVISIONAL, lead decision 2026-12-15, owner may override): relied on by `ws/revocation`

I8 reframed as "no irrevocable delegation". Every capability has a revoke path that the
delegate and the operator cannot block, and it reaches already-minted decisions. Workstream A
implements this as follows. The root anchor, or the issuer of the target or of any ancestor,
may revoke a capability and its subtree. Nothing undoes a revocation. The minter checks before
it signs, the PEP checks again after the spend, and stale state refuses
(`design/revocation.md`). If the owner overrides E41, the scope of `verify_holder` and the PEP
re-check need review.

## E37 (PROVISIONAL, lead decision 2026-12-15, owner may override): relied on by `ws/revocation`

The kernel never judges a violation. A disqualification of an issuer key is a k-of-n
attested determination made outside the kernel (`dos_authority::attest`). It is reversible by
the same threshold (`reinstate`) and is recorded in the append-only log. A reinstatement never
revives a holder revocation.

## E-A1 (ws/revocation): make `RevocationSource::revocation_epoch` required

The PEP's re-check after the spend depends on the source's revocation epoch. The default is
`Ok(0)`, which is correct only for a fixed source. A live source that keeps the default gets
no re-check (`RevocationRegistry` overrides it). Making the method required means adding it to
existing test fixtures (`dos-pep/tests/common`, `dos-kernel/tests/kernel.rs`,
`dos-authority/tests/{common,chain}.rs`) and to the gateway's `NoRevocationStore`. Editing
existing test files needs your approval. Recommended: approve, and make it required in the PR
that wires the registry into the gateway.

## E-A2 (ws/revocation): wire the registry and `mint_with_chain` into the gateway

The gateway still uses `NoRevocationStore` and `Minter::mint`, with the policy as the
authority. This waits for owner provisioning of capabilities (`design/trusted-path.md`
PR 2/13). Until then, a gateway decision can be revoked only by its token id.

## E-A3 (ws/revocation): local storage is not a root of trust for revocations

The revocation file is hash-chained: every entry commits to the hash of the one before it.
A torn line, a duplicate, an edited, removed or reordered entry, or an unverifiable record
refuses the open. Two things stay undetectable from the file alone (the same holds for
`spent.sqlite`):

- an operator who can write the kernel directory and cuts the last k lines;
- a replica feed that keeps calling `mark_synced` while it withholds a record.

Every entry has an audit entry with `entry_sha256` and `prev_sha256`, so the head is held
outside the file. `RevocationRegistry::head` should be compared with the audit log and with
owner-held replicas (workstream E), or with a signed upstream head. Decide whether one of
these must be in place before the gateway wiring (E-A2).

## E-A6 (ws/revocation, review round 1): every path verifies every record. DECIDED 2026-12-17

**Decided by the owner on 2026-12-17:** (1) a retired anchor key makes the file refuse to
open (fail closed, as implemented); (2) `at_ms` is strictly increasing per subject (as
implemented); (3) recovery from a pushed-ahead sequence is an owner-signed sequence reset.
Item 3 is NOT implemented yet: it needs a new record kind (encoding, parse, replay), an
owner key in the log and the registry (`open_with`, `with_keys`), its own audit entry and
tests, which is more than a small change in this round. It is follow-up work on
`ws/revocation`: a signed reset record, verified against the owner key, that lowers one
subject's sequence and is audited.

After the review (RV-3), restart replay and replica `ingest` apply the live checks to every
record. Holder and anchor records need the anchor keys (`open_with(.., keys, ..)`,
`with_keys`). Two consequences need an owner decision:

1. If an anchor key is removed from the key store, or no longer valid at a record's
   acceptance time, a file holding that anchor's records refuses to open. This fails closed,
   and an owner has to act. The alternative is to keep a retired anchor's key as
   "verify-only" for old records.
2. The per-subject sequence of a determination is its `at_ms`, so attestors must issue
   strictly increasing `at_ms` per subject. A determination with an `at_ms` at or below the
   last one for that subject is refused as `stale_determination`, even when it is genuine.
3. **Owner question (review round 2, RV2-1): an owner-signed sequence reset?** A
   determination's `at_ms` is now refused (`determination_in_future`, audited, sequence
   unchanged) when it is more than 5 minutes ahead of the trusted time (the E13.3 clock
   bound). That stops a new far-future record from making a key un-disqualifiable for
   ever. It does not recover a key whose sequence was already pushed far ahead: by a record
   accepted before this fix, by the first determination of a log that had no trusted time
   yet (the pure `RevocationLog` with no clock and no entry has no bound), or by an
   in-range but wrong clock reading (E13.3 is still open). The log is append-only, so the
   only way out is a new record type, for example an owner-signed reset of one subject's
   sequence, recorded and audited. Not built (lead decision): decide whether to add it, who
   signs it (the owner alone, or the owner plus k-of-n), and whether it may lower a
   sequence or only re-base it to the current trusted time.

## E-A8 (ws/revocation, review round 3, RV3-1): the registry's clock before `observe_now`

Lead decision: `RevocationRegistry::attest` must refuse (fail closed, audited) when there is
no trusted clock, and never take time from `at_ms`. A literal refusal before the first
`observe_now` would break existing tests that I may not edit (found by reading them, not by
running a strict variant): in
`crates/dos-kernel/tests/revocation.rs` the `disqualify` helper on registries that never
call `observe_now` (`a_disqualified_issuer_is_never_minted_under`,
`disqualification_beats_a_minted_but_unspent_decision`, `every_record_is_audited`,
`records_survive_a_restart`, `the_audit_log_holds_the_chain_head`,
`a_replica_does_not_take_an_unverifiable_reinstatement`), plus
`ingest_refuses_a_replayed_determination`, `the_delegate_cannot_revoke_upward_or_undo` and
`rotation_survives_a_restart`.

Implemented instead: before any `observe_now`, the registry bounds a
determination by the host wall clock (`SystemTime`). It never uses `at_ms`, a far-future
first determination is refused and audited (RV3-1 passes), and a determination is refused
(`store_unavailable`, audited) only when there is no clock at all (the wall clock unreadable
or out of range). Choose:

1. Keep the wall-clock fallback (recommended: the host clock is a trusted local clock, and
   the replica freshness rules still use only `observe_now`).
2. Strict refusal before `observe_now`: approve editing the tests above to call
   `observe_now(NOW)` first.

**DECIDED (owner, 2026-12-22): option 1.** The host wall clock is trusted at startup; the
existing tests are unchanged. Documented limit: before the first `observe_now`, the registry's
notion of time is only as good as the host clock.

## E-A4 (ws/revocation): policy choices to confirm

1. A disqualified key kills chains where it is a subject, not only where it is an issuer.
2. The attestor threshold is at least 2 (`MIN_THRESHOLD`), and there are at most 32
   attestors.
3. A revocation takes effect when it is appended, whatever `revoked_at_ms` says.
4. A revocation that lands between the spend and the effect burns the token. The call is
   refused, and a new decision is needed.
5. A failed revocation-file or audit write poisons the registry, so every effect stops
   until a restart from an intact file. A revocation can never be silently lost.

## E-A5 (ws/revocation): new invariant rows

`spec/INVARIANT_MAP.md` gains four rows marked "proposed": U-REVOKE-HOLDER,
U-REVOKE-CASCADE, U-REVOKE-USE and U-REVOKE-FRESH. U-REVOKE itself is unchanged. CLAUDE.md
asks for owner approval of any invariant change: approve or amend.
## E-A7 (ws/revocation, review round 1): edits that need your OK. DECIDED 2026-12-17

**Approved by the owner on 2026-12-17:** keep the INVARIANT_MAP edits to U-REVOKE-CASCADE
and U-REVOKE-FRESH and the stronger `revocation_future_only`. The text below is the
proposal as it was written.

Two edits made in the review-fix round touch protected material. They are in the branch
but are proposals until you approve them; revert them if you do not.

1. `spec/INVARIANT_MAP.md` (protected), two of the "proposed" rows from E-A5:
   - U-REVOKE-CASCADE gains: "Only a determination newer (per-subject sequence) than every
     earlier one about the key changes its state, so a replayed record never does. Every
     path (live, replica ingest, restart replay) applies the same checks." Evidence column
     adds `RevocationLog::attest`/`accept`/`replay`, Lean `lift_needs_newer`,
     `replayed_history_never_lifts`, TLA+ `LatestWins` and `rv_rev_findings.rs`.
   - U-REVOKE-FRESH gains: "A replica's sync time never exceeds its trusted local clock."
     and the mapping `dos-kernel (mark_synced)`.
   U-REVOKE and every non-revocation row are unchanged.
2. `formal/core-v2/Revocation.lean` (new in this branch, not on main): the statement of
   `revocation_future_only` changed. The old one (a decision on `L s` is unchanged when
   `L' s = L s`) was nearly trivial. The new one states both halves: a chain live at `s` is
   still allowed within the bound although a later log revokes it, and from `s' + B` it is
   refused everywhere; `witness_future_only` shows it is not vacuous. It adds the
   hypothesis `AppendOnly L`. Seven new theorems/witnesses for sequenced determinations
   were added (no existing statement weakened apart from this one).

## RV4-1 (ws/revocation, review round 4, S1): the clock ratchet. FIXED, for review

Finding (red team, `crates/dos-kernel/tests/rv4_ratchet.rs`, added unchanged): the
registry's `revoke_holder`/`revoke_anchor` raised the high-water clock on any `Ok`,
including `AlreadyInEffect`, and the E13.3 bound on a caller's `now` was relative to that
same mark. Replaying one valid revocation 120 times walked the trusted clock about 10 h
ahead, and `attest` then took a determination 10 h in the future.

Fix (both parts): (1) the clock moves only when a record was appended; (2) an absolute
anchor: a caller's `now` is refused past `min(high-water + monotonic elapsed, host wall
clock) + 5 min`, so no sequence of accepted calls, distinct or replayed, moves the clock
past wall + 5 min. An unreadable wall clock refuses the revocation (`store_unavailable`,
audited; a failed audit poisons). This rests on E-A8 (the host wall clock is trusted) and
on E-B9 (one clock rule for consent and revocation).

For the owner:
1. A deployment whose `observe_now` clock runs more than 5 minutes ahead of the host wall
   clock can no longer revoke at its own `now`; the revocation is judged at the high-water
   mark, but a `now` past wall + 5 min is refused. Confirm that the host wall clock is the
   ceiling (it follows from E-A8).
2. `observe_now` itself is not capped by the wall clock (it is the deployment's trusted
   clock by contract). If it must be, that is a change to the clock contract shared with
   consent (E-B9): decide, and it will be done in both places.
3. A holder or anchor revocation now needs a readable host clock. Fail closed was the
   instruction; the cost is that a host with a broken clock cannot revoke until it is fixed.

**DECIDED (owner, 2026-12-22, "I allow all"):** (1) yes, the host wall clock is the ceiling
(until signed time replaces it, LIM-CLOCK); (2) yes, cap `observe_now` by the same ceiling,
in revocation and in consent (E-B9), as a follow-up task; (3) accepted, fail closed.

## Merge note (2026-12-25, `ws/revocation` x `rust/integrate` with #17, #39, #42, #48)

ESCALATION.md merged append-only: `rust/integrate`'s text (consent v2, E33, E-F1-1) first, then
this branch's entries (E41, E37, E-A1 to E-A8, RV4-1) unchanged. No new id clashes, so nothing
was renumbered. A clash that predates this merge stays as it is: E10 (dos-audit, 2026-11) names
its own owner items "E-A1, E-A2, E-A3", which are not the `ws/revocation` items E-A1 to E-A3
below it; read E10's as "E10/A1..A3".

E-A2 (wire the registry and `mint_with_chain` into the gateway) is still open; the merge adds
only the hook: `TrustedPath::with_revocations` makes the trusted path's PEP ask a live
revocation source (tested in `crates/dos-gateway/tests/tp_revocation.rs`). The default is still
`NoRevocationStore`, the CLI/proxy does not open a `RevocationRegistry`, and `propose` mints
with `Minter::mint` (no capability chain), so row 21 on the trusted path covers the token id,
the kernel key's minimum epoch and the revocation epoch, not chain capability ids or principals.
Choosing the registry file location and the anchor keys is the owner's call (E-A2, E-A3).

Second merge (2026-12-29, `rust/integrate` 6a0bbc4 with #51): its E-GU-1 and E-GU-2 come
before this branch's entries, again append-only; no id clash.
