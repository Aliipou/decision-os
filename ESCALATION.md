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

## E44 (fix/classify-freeform, DEC-FF-01, S1): balanced auto-allows free-form executable input through a read-named tool. PENDING OWNER

Numbering: E42 is unused on every remote branch, but E43 is taken on `ws/audit-wal`; E44 is the
first number after every one in use, so it cannot clash when the branches merge.

An end-to-end attack on a test server: `query_database {"sql": "DROP TABLE users"}` is
classified `read` by its name (`query` is a read verb), and the balanced profile ALLOWs every
read tool, so the table was dropped with no approval. The oracle does the same
(`policy.py evaluate`: `"allow" if kind == "read"`), so this is a security case where the fix
makes Rust disagree with the oracle (CLAUDE.md: stop and ask). Finding:
`findings/decision-freeform.md` (definition of "free-form", the key list and why, what is not
covered).

Options:
1. **Adopt (implemented on `fix/classify-freeform`, not pushed):** in `evaluate`, under
   `balanced` only, a read-classified tool (by name or `hint:readonly`) whose arguments contain
   a free-form key at any depth ASKS (`balanced profile asks for read-only tools given free-form
   executable input (<token>)`). Strictly narrowing: rules, learned choices, `open`, `strict`,
   writes, the static check and `classify_tool` (and its oracle vectors) are unchanged; the
   purpose stays `profile:balanced:read`. 19 new policy vectors (10 with `oracle_expected` +
   `divergence`, 9 controls equal to the oracle), generated by
   `conformance/gen/policy_from_oracle.py`, which now also checks every case against an
   independent Python statement of the rule (no existing vector changes meaning).
2. Keep the oracle behaviour and document balanced as "the tool name decides" (the gap stays
   open; only `strict` or explicit rules protect databases and shells).
3. Wider: also classify by the argument VALUE (parse SQL or shell for write verbs). Rejected by
   the implementer: it is a deny-list over languages (SQL writes through `SELECT ... INTO`,
   functions, stacked statements), and it can only miss.
4. Narrower: whole-key match only (`sql`, `query`, `command`, ...), fewer false asks, but
   `raw_sql`, `sqlQuery`, `python_code` would still auto-allow.

**Recommended: 1 (adopt).** Cost: read tools with an ordinary key that holds a listed token now
ask under balanced (`search {query}`, `get_country {country_code}`, `cron_expression`); the owner
re-allows them per tool with an explicit allow rule.

Questions for the owner:
- Adopt option 1, with this key list? Add or drop words (`q`, `input`, `filter`, `pipeline` are
  NOT in it; `code` and `query` cause the most false asks)?
- Severity: S1 (fail-open on misclassification) or S0 (balanced's "read-only tools run" read as
  an authority promise, so this is an unapproved effect)?
- Should observe mode in the oracle-shaped PDP (`authority_verdict`) keep lifting this Ask like
  every other Ask (current behaviour, vector `pdp-freeform-drop-table-observe`)?

### E44 owner decision (2026-12-25, relayed by the lead) and what was done (2026-12-26)

1. **Adopted, as an allow-list, not a key deny-list** ("a key list alone fails open on the next
   unknown name"). Implemented on `fix/classify-freeform`: under balanced a read-classified tool
   is auto-allowed only when every argument key is in a known-safe set with a value of that
   key's kind; any other key (including `q`, `input`, `filter`, `pipeline`, `sql`, `query`,
   `command`, `code`), a nested object, free text in a number or flag key, multi-line text, or
   non-object arguments asks. The list and its reasons: `findings/decision-freeform.md`.
2. **Severity S0** (gate bypass by `docs/agents/REDTEAM.md`). Permanent red-team tests and
   vectors: `crates/dos-decision/tests/rt_dec_ff_01.rs`,
   `crates/dos-gateway/tests/rt_dec_ff_01_gateway.rs`,
   `conformance/vectors/policy/redteam-dec-ff-01-*.json`.
3. **Observe mode keeps Ask and Deny on both paths (E41).** The gateway engine already did. The
   PDP (`authority_verdict`) no longer lifts THIS Ask. Lifting every other Ask and Deny in the
   PDP is pinned by an existing unit test and two existing vectors, so it is escalated as E45
   instead of changed here.

Revision 1 (commit 698f2bc, a key deny-list) is superseded; its test file and 19 vectors were
never pushed and are replaced.

## E45 (fix/classify-freeform): observe mode in the PDP still lifts every other Ask and Deny. PENDING OWNER

The owner decided (on E44, per E41) that in observe mode an Ask stays an Ask and a Deny stays a
Deny on both paths. The gateway engine already does this. The oracle-shaped PDP
(`dos_decision::authority_verdict`) still returns ALLOW with `observe: would <ask|deny>: ...`
for everything except the DEC-FF-01 Ask. Changing that needs existing tests changed, which
CLAUDE.md forbids without an escalation:

- `crates/dos-decision/src/lib.rs` unit test at lines 212-220 (observe + deny rule asserts the
  reason starts with `observe: would deny: `, an ALLOW);
- vectors `conformance/vectors/policy/pdp-14.json` and `pdp-15.json` (observe + deny rule and
  observe + ask rule, expected ALLOW);
- `crates/dos-decision/tests/policy_vectors.rs` compares every vector's `expected` and does not
  honour `supersedes`.

Options:
1. **Recommended:** as E12 did for install: new vectors that `supersede` pdp-14/pdp-15 with
   DEFER/DENY and `oracle_expected` ALLOW, `policy_vectors.rs` taught to skip superseded
   vectors (like `dos-install/tests/vectors.rs`), the lib.rs unit test's assertion replaced by
   the enforce verdict, and `authority_verdict` returning the enforce verdict with the prefix
   `observe mode does not lift a <decision>: ` in observe mode.
2. Keep the PDP as the oracle (it is not on the shipped path: the gateway engine is) and record
   the PDP's observe behaviour as an accepted oracle-compatibility exception.

Decision needed: approve option 1 (the test and vector changes listed above), or option 2.

## E46 (fix/classify-freeform, E44 allow-list): two existing gateway tests assume a read with any argument runs. PENDING OWNER

The E44 allow-list (a balanced read runs only when every argument key is known to be safe) is
implemented and its own tests pass, but it turns two EXISTING `dos-gateway` tests red. They
cannot be changed without this escalation (CLAUDE.md), so the allow-list is committed on the
local branch `fix/classify-allowlist` and is NOT pushed; PR #52 (`fix/classify-freeform`)
still carries revision 1 (the key deny-list) and is unchanged.

`cargo test --locked -p dos-gateway --no-fail-fast --test fixes --test trusted_wire ...`
(2026-12-29), exit 101:

1. `crates/dos-gateway/tests/fixes.rs:121`
   `corrupt_learned_file_still_asks_where_the_policy_asks_and_ignores_observe`:
   `read_file {"n": 0}` in observe mode with a corrupt learned file must be `Deny` (an Allow is
   refused when the learned file is unusable). With the allow-list `n` is an unknown key, the
   call is an Ask, and an Ask stays an Ask: still refused-until-approved, but not the asserted
   `Deny`.
2. `crates/dos-gateway/tests/trusted_wire.rs:177`
   `trusted_path_allowed_runs_through_the_pep_denied_never_forwarded`: `read_file {"path":
   "/tmp/x", "n": 1}` and `resources/read {"uri": "file:///r"}` must run. With the allow-list
   `n` and `uri` are unknown keys, both ask, and the test's client cancels them.

`n` is a placeholder key in both tests (it carries no meaning). `uri` is real: every MCP
`resources/read` sends exactly `{"uri": ...}`, so with the allow-list as it stands every
resource read asks under balanced.

Options:
1. **Recommended:** (a) change the two tests' placeholder `n` to a safe key with the same role
   (`limit`), leaving every assertion as it is; (b) add `uri` as an identifier key ONLY for the
   gateway's `resources/read` request (the protocol method, not a tool of that name), or keep
   `uri` out and accept that resource reads ask (then the third assertion in `trusted_wire.rs`
   changes too).
2. Keep the tests; widen the allow-list with `n` and `uri` for every tool. Not recommended:
   `n` is meaningless and `uri` also covers `fetch {uri}`.
3. Keep revision 1 (deny-list) on PR #52. Rejected by the owner on 2026-12-25.

Decision needed: approve option 1 (which of 1b), after which the allow-list commit moves onto
`fix/classify-freeform` with the two test edits.

## Owner decisions 2026-12-29 on E44, E45, E46 (relayed by the lead; "decide so it can become a standard / infrastructure"; fail-closed wins)

- **E44: decided.** The allow-list of revision 2 is the rule (see the E44 owner decision above).
  `uri` is NOT allow-listed: a URI can name any scheme or host, so it is not a known-safe
  identifier. Under balanced every `resources/read`, and any read with a `uri`, asks.
- **E45: decided, option 1.** Observe mode never turns an Ask or a Deny into an Allow on any
  path; it may only log. Implemented in `authority_verdict` (reason prefix
  `observe mode does not lift a <ask|deny>: `, the gateway engine's words). Vectors `pdp-14`
  and `pdp-15` are kept unchanged and superseded (E12 style) by `pdp-observe-deny-kept` and
  `pdp-observe-ask-kept`; `crates/dos-decision/tests/policy_vectors.rs` now honours
  `supersedes` and requires those two to stay superseded; the `lib.rs` unit test
  `pdp_verdicts` now expects DENY with the new reason (a comment records the old expectation).
- **E46: decided.** (a) In `crates/dos-gateway/tests/fixes.rs` and `trusted_wire.rs` the
  placeholder key `n` became `limit`, every assertion kept. (b) `uri` not allow-listed, so the
  `trusted_wire.rs` resource-read expectation changed to: refused (an unapproved Ask), never
  served, no intent or outcome in the audit. Nothing else in those tests changed.
- PR: the work is on `fix/classify-allowlist` (PR into `rust/integrate`); PR #52 is closed as
  superseded. Not merged.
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
