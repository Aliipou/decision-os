# Design: policy enforcement point (`dos-pep`)

## Goal

Port the executor of `oracle/decision-os-min/decision_os_min/execute.py` to a new
trusted crate `crates/dos-pep`. `Pep::execute` runs an effect only when a decision
signed by a trusted key is bound to the exact action, permits it, is unexpired and
unrevoked, its obligations hold, its one-time token is spent now for the first time,
and an audit entry is durable. Every call is audited, every refusal included (closes
DM-1 and CS-1). Invariants: U-SIG, U-BIND, U-EXPIRY, U-REVOKE/U-EPOCH (through
`RevocationSource`), U-ONCE, U-AUDIT, U-MEDIATE, U-CORE.

Out of scope: minting and signing decisions (kernel task), the action fingerprint
as a `dos-core` module (fingerprint task; `dos-pep` holds a private copy until it
lands, see Open decisions), tool registries, sandboxes.

## Two approaches

**A. Port the oracle as is.** One audit entry per call, written after the spend and
before the effect; refusals audited in an outer `except`. Simple, but a crash between
spend and audit burns a token with no trace, and the outer `except` is exactly where
the oracle lost five refusal paths (DM-1).

**B. Pure check pipeline plus intent/outcome audit.** All checks are one pure function
from the inputs to `Result<Checked, Code>`; nothing can leave it without a code. Then:

1. a refusal writes one entry `kind:"refused"` and returns;
2. otherwise write `kind:"intent"` (token id, action binding, decision digest, payload
   digest); its receipt (`seq`, `entry_hash`) is the correlation id;
3. spend the token;
4. run the effect;
5. write `kind:"outcome"` with `intent_hash`, `executed` and the result class. A
   failed spend after a durable intent also writes an outcome (`executed:false`).

**Choice: B.** Every call writes exactly one entry before any effect (the refusal or
the intent), as U-AUDIT requires; the executing path adds one outcome entry after the
spend. The extra entry is a divergence from the oracle (one entry per call) and is
listed as an escalation in `status/pep.md` for Ali to confirm the reading of U-AUDIT.

## Crash consistency

| Crash between | Log shows | Token | Effect | After restart |
|---|---|---|---|---|
| checks and intent | nothing | unspent | no | the caller may resubmit; still at most one effect |
| intent and spend | intent, no outcome | unspent | no | `unknown_outcomes` reports it; a resubmit may run once, never twice |
| spend and effect | intent, no outcome | spent | no | reported as unknown outcome; replay refused |
| effect and outcome | intent, no outcome | spent | yes | reported as unknown outcome; replay refused |

The effect runs at most once because it is only reached by the single winner of the
spend. `dos_pep::unknown_outcomes(entries)` is a pure function over parsed audit
entries that lists intents without an outcome. The PEP never retries anything.

## Inputs

`Request { decision: &[u8], signature: &str, action: &[u8], token_id: &str, now_unix_ms: i64 }`
and `effect: FnOnce(Permit<'_>) -> Result<T, E>`. `Permit` has a private constructor,
so the closure can only be called by the PEP (U-MEDIATE at the type level; it does not
stop a host that keeps another handle to the same tool, which is the gateway's job).
The permit holds a reference to the payload value the fingerprint was computed from:
the action is parsed once, there is no re-parse between check and use (TOCTOU).

Time: the PEP keeps a high-water mark of every `now` it has seen and checks against
the maximum, so a clock moved backwards cannot revive an expired token.

## Decision wire format v1 (proposal, no `spec/decision.md` exists yet)

A strict I-JSON object (`dos_core::canon::parse_strict`); the signed bytes are
`to_jcs(decision)` under domain `decision`. Required: `v` (1), `kid` (32 hex),
`verdict` (string; missing or non-string is DENY), `action_ref`, `action_binding`
(64 hex), `issued_at_ms`. For a permitting verdict also: `capability`, `token_id`,
`token_expires_at_ms`. Optional: `reason`, `transformed_payload` (object; required for
LIMIT), `containment` (object with `allowed_tools`; required for CONTAIN),
`capability_ids` (array of strings), `epoch` (integer, default 0). Other fields are
signed and ignored. Integers are exact in [-(2^53-1), 2^53-1].

Fingerprint (oracle `action_fingerprint`, over JCS): SHA-256 hex of the JCS of
`{actor, capability, action_purpose, data_labels (sorted), action_ref, payload}`, with
`capability = action.capability or "tool:" + action.tool`, `action_ref = nonce or
action_ref or ""`, `payload` missing or null as `{}`.

## Refusal order

The first failing check is the code. `D` = denied, `F` = deferred, `I` =
indeterminate (could not establish the facts: safe stop, do not act, do not retry
blindly).

| # | Check | Code | Class |
|---|---|---|---|
| 1 | decision <= 64 KiB, action <= 1 MiB, signature <= 128 chars, token id <= 256 bytes | `input_too_large` | D |
| 2 | decision parses strictly to an object | `malformed_decision` | D |
| 3 | `v` is exactly 1 | `bad_version` | D |
| 4 | `kid` is 32 lowercase hex | `bad_kid` | D |
| 5 | signature is 128 lowercase hex, `S < L` | `bad_signature` | D |
| 6 | key store answers | `key_store_unavailable` | I |
| 7 | kid is trusted at `now` | `unknown_kid` | D |
| 8 | stored key is a valid strong key | `untrusted_key` | D |
| 9 | `verify_strict` over domain `decision`, kid of the key equals `kid` | `bad_signature`, `kid_mismatch` | D |
| 10 | signed fields have their types | `malformed_decision` | D |
| 11 | action parses strictly to an object with typed fields | `malformed_action` | D |
| 12 | `capability` and `tool` agree when both given | `ambiguous_action` | D |
| 13 | recomputed fingerprint equals `action_binding` | `binding_mismatch` | D |
| 14 | live action ref equals signed `action_ref` | `action_ref_mismatch` | D |
| 14a | signed `context_digest` (absent = none) equals `context_digest(hints of this call)` (`execute_in_context`; `execute` = no hints) | `context_mismatch` | D |
| 15 | verdict DEFER | `verdict_defer` | F |
| 16 | verdict not permitting (DENY, off-lattice, missing) | `verdict_deny` | D |
| 17 | `token_id` present, equals the presented token | `missing_token`, `token_mismatch` | D |
| 18 | `issued_at_ms <= now` | `not_yet_valid` | D |
| 19 | `now < token_expires_at_ms` | `expired` | D |
| 20 | signed `capability` equals the action's | `capability_mismatch` | D |
| 21 | revocation source answers; nothing revoked; `epoch >= min_epoch(kid)` | `revocation_unavailable` (I), `revoked`, `stale_epoch` | |
| 22 | CONTAIN: tool in `containment.allowed_tools` | `contain_not_allowed` | D |
| 23 | LIMIT: `transformed_payload` present | `limit_without_payload` | D |
| 24 | intent entry durable | `audit_unavailable` | I |
| 25 | spend: store answers, first spender | `spent_store_unavailable` (I), `already_spent` (D), `bad_token_id` (D) | |
| 26 | revocation epoch unchanged since the read before row 21, or row 21 passes again (ws/revocation) | `revocation_unavailable` (I), `revoked`, `disqualified`, `stale_epoch` | |

Row 0 (ws/revocation): before anything else is read, the PEP reads
`RevocationSource::revocation_epoch`. If that read fails, the call is refused with
`revocation_unavailable`. Row 21 also checks the signed `principals` (if present) with
`any_disqualified` and refuses with `disqualified` (D). Design: `design/revocation.md`.

Steps 1 to 23 are pure. A refusal at 1 to 23 writes one `refused` entry; its write
failing is reported in `Refusal::audit` (the call is refused either way). A refusal at
25 or 26 writes the outcome entry for its intent. After 26 the token stays spent.

## Failure modes (each MUST refuse, never run the effect)

Forged, unsigned, wrong-domain, wrong-kid or re-signed decisions; a decision bound to a
different action, nonce, payload, labels, purpose or capability; DENY, DEFER and
off-lattice verdicts; expiry at the exact instant; future `issued_at`; a clock moved
backwards; revoked capability or token; stale epoch; replay; a spent store, key store,
revocation source or audit sink that errors; malformed, duplicate-key, NaN or oversized
inputs; CONTAIN without the tool allowlisted; LIMIT without a transformed payload.
An effect that panics is caught after the spend and recorded as `effect_panicked`.

## Divergences from the oracle

- DM-1: the five unaudited oracle paths are audited (missing decision, non-object
  decision, unfingerprintable payload, audit failure on refusal, kernel-side raise is
  out of scope here).
- Intent/outcome entries (approach B) instead of one entry per call.
- Signature scheme v1 (`v`, `kid`, domain tag; KNOWN_GAPS DM-4); expiry in Unix ms
  from the caller's clock, not `datetime.now()`; `issued_at_ms` checked.
- A payload that is present and not an object (`[]`, `0`, `""`) is `malformed_action`;
  the oracle's `or {}` turns falsy values into `{}`.
- One effect callback instead of a tool registry; the permit carries the signed tool
  name, so "no executor registered" is the host's refusal, before calling the PEP.
- Revocation and epoch checks (no oracle analog; U-REVOKE).

## Test plan

`crates/dos-pep/tests/`: `pep.rs` (happy paths ALLOW, LIMIT, CONTAIN and each
refusal row), `attacks.rs` (the red-team list in the brief, kept permanently),
`crash.rs` (failure injected between every step, `unknown_outcomes`),
`concurrency.rs` (N threads, one decision, exactly one effect, with the memory, file
and sqlite stores), `oracle_fingerprint.rs` (fingerprints computed by the frozen
oracle on ASCII inputs must match). Conformance: area `executor` in
`conformance/vectors/executor/` and `crates/dos-core-adapter/src/areas/executor.rs`.

## Implementation notes (task/pep-impl)

Changes against the text above, made while coding:

- `Request` carries the live `authority: Verdict` (no default) and `evaluators: &[Verdict]`.
  Effective verdict = `meet(signed, compose_with(authority, evaluators))`; it can only lower the
  signed verdict, and obligations (LIMIT payload, CONTAIN allowlist) follow the effective verdict.
- New refusal `bad_time` (now outside +-(2^53-1)); new `effect_panicked` (Indeterminate).
- Context binding (PR #17 round 2, S3-2(d)): the hints a policy was asked with change its
  answer but are not part of the action, so the kernel signs `context_digest` =
  `dos_core::fingerprint::context_digest(hints)` (SHA-256 hex of the JCS of
  `{"hints": <sorted>}`; absent when there are no hints, so earlier decisions and every
  vector keep their bytes). `Pep::execute_in_context(req, hints, effect)` refuses a decision
  whose signed digest differs from the call's (`context_mismatch`, row 14a), before the
  spend. Purpose and labels were already bound by the fingerprint.
- Revocation is asked about the signed `capability_ids` plus the token id.
- The audit log holds digests only (decision, action, token, payload), never the raw token id or payload.
- `audit_unavailable` is reported without a second write attempt (`Refusal::audit` is an error).
- A trusted key equal to the conformance test key is `untrusted_key`.
- `dos_core::fingerprint` is still a stub, so `crates/dos-pep/src/fingerprint.rs` is the private copy
  the Open decisions allowed; swap it when that task lands.
- Not built here: conformance vectors/adapter for area `executor`, oracle cross-check of the
  fingerprint (Python is unavailable in this environment; tests use an independent re-derivation).
