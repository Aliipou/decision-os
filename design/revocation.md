# Revocation (workstream A)

Decision E41 (provisional, lead decision 2026-12-15, owner may override): I8 is "no
irrevocable delegation". Every capability has a revoke path that the delegate and the
operator cannot block, and it reaches capabilities that are already minted. Findings: J2-04,
J3-05, J5-01, J6-06, J7-14, J8-01 (`theory-read/JUDGE-SYNTHESIS.md`, row A).

Branch `ws/revocation`, stacked on `task/trusted-path-1` (PR #17), because the kernel minter
and the PEP spend path come from it.

## 1. Goal

1. Only a holder above the target can revoke a delegated capability and its subtree, and
   the revocation takes effect at once. A holder above the target is the root anchor or the
   issuer of the target or of any ancestor.
2. One revocation state, with a revocation epoch. The kernel minter checks it before it
   signs, and the PEP checks it before it releases an effect.
3. Cascade: revoking a link kills every descendant. A k-of-n attested disqualification of a
   principal key kills every chain in which that key is an issuer or a subject.
4. Revocation beats a minted but unspent decision. The PEP checks again at use, after the
   one-time spend and before the effect, so no window opens between the check and the use.
5. Fail closed when the revocation state is older than a configured staleness bound.
6. Records are append-only and audited. Revocation is future-only: past decisions and their
   audit entries stay as they are.

## 2. Mechanism

| Piece | Where | What it does |
|---|---|---|
| Holder notice | `dos_authority::SignedRevocation::verify_holder` | Uses the existing notice format (`{"v","kid","target","revoked_at_ms"}`, domain `revocation`), checked against the authentic chain that contains the target. The root must be trusted at the time of the check. Expiry and liveness are not required. The signer's kid must be the `kid` of some link at index `<= target`. That is the root anchor for link 0, or otherwise the issuer of that link, which is the subject of the link before it. The signature is checked with the root key from the `KeyStore`, or with the issuer key embedded in that link, which has already been verified. |
| Anchor notice | `SignedRevocation::verify`; `RevocationRegistry::revoke_anchor` | The root anchor revokes by id alone. In the registry the signer must be trusted by the registry's own anchor keys (`with_keys`, the keys `ingest` and the replay at open use) as well as by the caller's store, so a key that only the caller trusts (an operator or kernel key) cannot revoke, and a registry without anchor keys takes no anchor revocation. An anchor notice names only an id, so it is not scoped to the root of the target's chain; a chain-scoped root revocation is the holder path with the root as signer (link 0). |
| Disqualification | `dos_authority::attest` | `{"v","type":"disqualify"/"reinstate","subject","evidence","at_ms"}` in domain `revocation`. `at_ms` is the per-subject sequence: a determination is accepted only if its `at_ms` is strictly greater than that of every earlier determination about the same subject in the log (`StaleDetermination` otherwise), and the first one needs `at_ms > 0`, as the Lean gate `step` (RV2-2). `at_ms` must also be at most the trusted time plus 5 minutes (`MAX_DETERMINATION_SKEW_MS`, the E13.3 clock bound), else `DeterminationInFuture` (RV2-1): without the bound one genuine record with a far-future `at_ms` would make its subject un-disqualifiable for ever. In the registry (`attest`, `ingest`) the trusted time is the high-water clock, or the host wall clock before any `observe_now` (review round 3, RV3-1; E-A8); it is never taken from a determination's own `at_ms`, and with no clock at all the determination is refused (`store_unavailable`, audited). An entry is stamped with the trusted time, so acceptance never creeps ahead of the clock. A refusal changes nothing, in particular not the sequence, and the registry audits it (`revocation_refused`; an audit failure poisons). Only the bare library call `RevocationLog::attest` without a clock (not reachable from the registry) falls back to the log's own time. A replayed old reinstatement therefore cannot lift a newer disqualification (RV-1), a replayed old disqualification cannot undo a newer reinstatement (RV-2), and no record already in the log is accepted twice. Its member set is disjoint from a notice's, so one can never be parsed as the other. It carries `k` signatures from distinct attestors in an owner-configured `Attestors` set, with `2 <= k <= n <= 32`. A signature that is unknown, repeated or bad refuses the whole determination (E37: the determination is made outside the kernel, by k-of-n, reversibly, and is recorded). |
| Attestor rotation | `dos_authority::SignedRotation` | `{"v":1,"type":"rotate","seq","threshold","keys"}`, signed by k of the CURRENT set, with `seq` = number of earlier rotations + 1. A rotation is a log record, so the history of sets is in the log. Each record is verified against the set valid at its position, and a restart from the genesis set replays every rotation, so rotation never locks the registry. |
| Log | `dos_authority::RevocationLog` | Append-only, hash-chained `Vec<Entry>`. An entry is `{"accepted_at_ms","prev","record"}`; `hash` is SHA-256 of that JCS, and `prev` is the hash of the entry before it (zeros for the first). It also keeps a set of revoked ids, a set of disqualified kids, the last determination sequence per subject, and the current attestor set. The epoch is the record count. No operation removes a record or un-revokes an id. A reinstatement only lifts a disqualification, never a holder or anchor revocation. A repeat of a revocation already in effect appends nothing; a repeated determination is refused. Implements `RevocationSource`. |
| Live registry | `dos_kernel::RevocationRegistry` | The log behind one `Mutex`. Entries go to a file of JCS lines, written and fsynced, and an audit entry (`type: revocation`, with `entry_sha256` and `prev_sha256`) goes through an `AuditSink`. The effect is applied in memory first. If the file or the audit write fails, the registry is poisoned: every read refuses, so all effects stop and a revoked one never stays alive. At open, every line is replayed. A torn, non-canonical, effect-free or unverifiable line refuses the open. |
| One acceptance rule | `RevocationLog::accept` and `replay`; `RevocationRegistry::ingest` and `open_with` | Every record passes the live checks on every path. Holder records are checked against the stored chain and the trusted anchor keys, and anchor records against the anchor key. Determinations need k-of-n of the set valid at their position and must pass the sequence rule. Rotations need the current set and the next number. `ingest` (the replica feed) uses the registry's anchor keys (`with_keys`) at its trusted clock; without keys, or before any valid clock reading, it refuses holder and anchor records. Live holder and anchor revocations are judged at the trusted clock too: the caller's `now` is raised to the high-water mark, as `Minter::clock` does, and an out-of-range `now` is ignored, so a rolled-back caller clock cannot use an expired anchor key and a corrupt one cannot block a revocation. A `now` more than 5 minutes ahead of the high-water mark plus the monotonic time since it last moved (before any reading: the wall clock) is refused (E13.3), and the caller's `now` moves the clock only after its record verified and was accepted (RV3-2), so a refused call cannot pin replica freshness. `replay` (at restart) also requires `prev` to equal the current head and the recomputed hash to match. Acceptance never depends on the transport (RV-3). One consequence: if an anchor key is removed from the key store, a file holding its records refuses to open, and an owner has to act (E-A6). |
| Chain check | `verify_chain_live`, `BuiltinPdp::decide_live` | `verify_chain_owned`, then `any_disqualified(chain_principals(chain))`. |
| Minter | `Minter::mint_with_chain` | The authority input is `decide_live` over the chain, from the revocation source, at `now`. A refusal signs nothing (`MintError::Authority(code)`). The signed decision carries `capability_ids` (every link) and `principals`. |
| PEP | `dos_pep::Pep::execute` | Reads `revocation_epoch()` before row 21. Row 21 now also checks the signed `principals` (`disqualified`). After the spend it reads the epoch again. If the epoch moved, it repeats row 21 before the effect. A refusal there writes the `not_run` outcome, and the token stays spent. |
| Staleness | `dos_core::store::StalenessBound` | Wraps a replica (`RevocationFreshness::synced_at_ms`). `any_revoked` and `any_disqualified` refuse when `now - synced > bound` or the subtraction overflows. |
| Sync clock | `RevocationRegistry::observe_now`, `mark_synced` | `observe_now` feeds the deployment's trusted local clock, a high-water mark that never moves back. A reading outside `0..=2^53-1` ms is ignored, as `Minter::clock` does, so it never enters the mark: it can neither pin freshness nor block `ingest` (RV2-3, RV2-4). `mark_synced(at)` stores `min(at, clock)`. Clamps are coalesced: the first of a run is audited (`revocation_sync_clamped`), the rest are counted (`sync_clamps`), and the next unclamped sync writes one `revocation_sync_clamp_run` entry with the count when it is above 1. A failed audit write poisons the registry. A feed that claims a future sync time (`i64::MAX`) therefore cannot pin freshness: the replica goes stale `bound` ms after the last time the local clock has actually seen (RV-4). Before the first `observe_now`, every sync is clamped to stale. |
| Minter clock | `Minter::clock` | The high-water mark of every valid `now_ms` the minter has been given, so a rolled-back clock cannot reopen an expired or revoked window. An out-of-range time passes through unchanged, is refused as `bad_time`, and does not move the mark. |
| Contract | `dos_core::store::RevocationSource` | Two new provided methods. `any_disqualified` defaults to `Ok(false)` for an empty list and `Err(Unavailable)` otherwise, so a source with no feed fails closed. `revocation_epoch` defaults to `Ok(0)`, which is correct only for a fixed source (owner item E-A1). `&T` forwards every method. |

Check order in the PEP: epoch read, then rows 1 to 20, then row 21 (revoked ids and the
token, disqualified principals, min epoch), then the obligations, the intent entry, the
spend, the epoch read, the re-check if the epoch moved, and the effect.

Why this is safe from a check-to-use race. Take a revocation R committed under the registry
lock. Either R is committed before the PEP's first epoch read, and row 21 sees it. Or R is
committed after that read and before the second one, so the epoch differs and the re-check
sees it. Or R is committed after the second read, which means it comes after the release
decision; nothing but the effect closure follows that read. The TLA+ model checks this
(`formal/revocation/RevocationRace.tla`): no error, 14450 distinct states. With the re-check
removed, TLC finds the counterexample (revoke between row 21 and the spend). The same model
has determinations with sequence numbers, which an adversarial network may deliver any
number of times and in any order. `LatestWins` (the state is the one set by the newest
determination delivered) holds with the gate. With `SeqGate = FALSE`
(`RevocationRaceNoSeq.cfg`), TLC finds the replay. The test model
`no_interleaving_runs_an_effect_after_the_revocation` (dos-kernel) injects the revocation at
each of the PEP's store calls in turn, using the real minter, registry and PEP.

## 3. Threat model

| Attacker | Attempt | Result |
|---|---|---|
| Delegate (subject of the target) | revoke its parent, block a revocation, undo one | Refused with `RevokerNotAncestor`. No notice needs its signature. No operation un-revokes. Its own signed reinstatement is not from an attestor. |
| Descendant / bystander / operator key | revoke | Refused with `RevokerNotAncestor`, because it issued no link at or above the target. |
| Forger | a notice claiming a holder's kid | The signature is checked against that link's key, so the notice is refused. |
| Single attestor / operator | disqualify or reinstate | Below threshold, so `AttestationInsufficient`. |
| Anyone holding an old determination | replay it after a newer one (RV-1, RV-2) | `StaleDetermination`: its sequence is not newer. |
| Replica feed | inject a forged record, or claim a future sync (RV-3, RV-4) | `ingest` verifies it like a live record; `mark_synced` is clamped to the local clock and audited. |
| Bad local clock reading | `observe_now(i64::MAX)` to pin freshness or block ingest (RV2-3, RV2-4) | Ignored: out-of-range readings never enter the mark. An in-range far-future reading still ratchets it (E13.3, open). |
| k-of-n attestors (by mistake or collusion) | a determination with a far-future `at_ms` to make a key immune (RV2-1) | `DeterminationInFuture`, audited; the sequence is unchanged. |
| Operator or kernel key in the caller's key store | anchor-revoke any id | Refused unless the registry's own anchor keys trust the signer. |
| Old attestor set | act after a rotation | Refused: records are verified against the set valid at their position. |
| Clock rollback at the minter | reopen a window | The minter uses its high-water time. |
| Holder | back-date or post-date a notice | Has no effect: a revocation takes effect when it is appended. |
| Network partition / lagging replica | serve old state | `StalenessBound` refuses after the bound, so the PEP returns `revocation_unavailable` and the minter returns `store_unavailable`. |
| Failing disk or audit sink | lose a revocation | Effect first, then poison: every read refuses. |
| Torn or edited revocation file | drop a record | A torn tail, a duplicate, a removed or reordered entry (hash chain), non-canonical bytes or an unverifiable record refuses the open. A cut tail is detected only against the audit log or a replica (§4). |
| Race | spend a minted token as a revocation lands | The re-check after the spend refuses (§2). |

## 4. What it does NOT do

- What the hash chain does not detect on its own: an operator with write access who cuts
  the tail of the file (the last k lines), or who rewrites the whole file into another valid
  chain of genuine records. Removing, reordering or editing any entry before the last one is
  detected at open (`prev` mismatch). The head is held outside the file: every audit entry
  carries `entry_sha256` and `prev_sha256`, and `RevocationRegistry::head` should be compared
  with the audit log and with owner-held replicas (workstream E). Local storage is not a
  root of trust (E-A3).
- No transport or replication protocol. `RevocationRegistry::ingest` and `mark_synced` are
  the hooks. The feed does not have to be authenticated for safety, because `ingest`
  verifies every record itself and `mark_synced` is bounded by the local clock. A feed can
  only withhold records. If it stops syncing, the staleness bound turns that into refusals.
  A feed that keeps calling `mark_synced` while withholding a record is not detected; that
  needs a signed upstream head (E-A3).
- The gateway (`dos-gateway::trusted`) still uses `NoRevocationStore` and the policy path
  (`Minter::mint`). Wiring `RevocationRegistry` and `mint_with_chain` into it waits for owner
  provisioning of capabilities (`design/trusted-path.md` PR 2/13). Until then a gateway
  decision has no capability ids, and the PEP can revoke it only by token id.
- No raising of the min-epoch (`RevocationLog::min_epoch` is 0). Epoch floors stay with
  the anchor's key store.
- The kernel does not judge whether an issuer violated a right (E37). It only enforces a
  k-of-n determination.
- A revocation can never be undone by anyone, including the holder who issued it. To
  restore access, the holder issues a new capability.
- No sequence reset. If a far-future determination was accepted before the RV2-1 bound
  existed (or by a log that had no trusted time for its first record), its subject stays
  immune; recovery is an owner-signed sequence reset (owner decision of 2026-12-17,
  E-A6), which is follow-up work and not built.
- An in-range but wrong reading given to `observe_now` still ratchets the high-water mark
  (`observe_now` is the trusted clock feed and is not bounded; E13.3 for the PEP is open).

## 5. Tests and proofs

- `crates/dos-authority/tests/revocation.rs` (28 tests, including 6 proptests: exact
  cascade, no one below the target can revoke, log monotone, `fresh_enough` exact, hash
  chain, rotation, sequence).
- `crates/dos-kernel/tests/revocation.rs` (19 tests: minter and its clock, registry,
  persistence, poisoning, staleness, the sync clamp, verified ingest, the audit-held head,
  rotation across a restart, the interleaving model).
- `crates/dos-pep/tests/revocation.rs` (9 tests: principals, the re-check, epoch failures).
- Reviewer tests, kept unchanged: `crates/dos-authority/tests/rv_rev_findings.rs` (RV-1,
  RV-2), `crates/dos-kernel/tests/rv_rev_findings.rs` (RV-3, RV-4),
  `crates/dos-authority/tests/rv2_seq_poison.rs` (RV2-1, RV2-2) and
  `crates/dos-kernel/tests/rv2_clock.rs` (RV2-3, RV2-4) and `crates/dos-kernel/tests/rv3_clock.rs`
  (RV3-1, RV3-2).
- Round 2 fixes: `crates/dos-authority/tests/revocation_r2.rs` (3 tests: the skew bound
  with and without a clock, the first sequence) and `crates/dos-kernel/tests/revocation_r2.rs`
  (14 tests: the audited refusal (live and over ingest), the wall-clock bound before any
  `observe_now`, the E13.3 bound on a caller's `now`, a refused call not moving the clock, the exact bound on both paths, poisoning, replay, the
  trusted clock for holder and anchor revocations, the anchor-key restriction, the
  coalesced clamp and its poisoning).
- `formal/core-v2/Revocation.lean`: `revoked_no_allow_after_bound`,
  `disqualified_no_allow_after_bound`, `cascade_covers_descendants`, `disqualify_cascades`,
  `revocation_irrevocable` (trivial: list membership survives an append; what it rests on
  is the model choice that no record type removes a revocation), `reinstate_never_revives`,
  `holder_accept_iff`, `bystander_cannot_revoke`, `delegate_cannot_revoke_upward`,
  `revocation_future_only` (both halves, witnessed by `witness_future_only`),
  `stale_refuses`. For sequenced determinations:
  - state form (no time, no `Allow`): `replay_is_noop`, `lift_needs_newer`,
    `replayed_history_never_lifts` and `disqualified_no_allow_after_bound_seq`. Despite its
    name, the last one says only that the disqualification state survives a stream with
    no newer reinstatement; round 1 documented it wrongly as a time-bound `Allow` result.
  - `Allow` form (round 2): `disqualified_no_allow_after_bound_gated` and
    `replayed_history_no_allow_after_bound` tie a determination log that grows only through
    the gate (`run`) to `ChainOk`/`Allow` through a log with the same disqualification state
    (`toLog`, `disq_toLog`), witnessed by `witness_replay_gated` (fresh reader, so the
    refusal is not from staleness).
  - clock bound (RV2-1): `stepB_far_future_noop`, `stepB_bounded`, `never_immune`, and tied
    to `Allow` (round 3): `runB`, `lift_needs_newer_B`,
    `disqualified_no_allow_after_bound_clocked`, `runB_bounded`, `never_immune_no_allow`.
    The Rust registry gate is the model's `stepB` by reading, not by a mechanical refinement.
  The Lean model has no record for the at_ms = 0 case beyond `step` itself (RV2-2 is a
  Rust change to match it). There are 8 witnesses. Lean exits 0, with standard axioms
  only.
- `formal/revocation/RevocationRace.tla` with four configs: safe, the no-re-check mutant,
  the no-sequence-gate mutant, and reachability. Not changed in round 2 (the clock bound is
  modelled in Lean only).
