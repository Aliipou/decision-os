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
| Anchor notice | `SignedRevocation::verify` (unchanged) | The root anchor revokes by id alone. |
| Disqualification | `dos_authority::attest` | `{"v","type":"disqualify"/"reinstate","subject","evidence","at_ms"}` in domain `revocation`. Its member set is disjoint from a notice's, so one can never be parsed as the other. It carries `k` signatures from distinct attestors in an owner-configured `Attestors` set, with `2 <= k <= n <= 32`. A signature that is unknown, repeated or bad refuses the whole determination (E37: the determination is made outside the kernel, by k-of-n, reversibly, and is recorded). |
| Log | `dos_authority::RevocationLog` | Append-only `Vec<Record>`, plus a set of revoked ids and a set of disqualified kids. The epoch is the record count. No operation removes a record or un-revokes an id. A reinstatement only lifts a disqualification, never a holder or anchor revocation. A repeat of a record already in effect appends nothing. Implements `RevocationSource`. |
| Live registry | `dos_kernel::RevocationRegistry` | The log behind one `Mutex`. Records go to a file of JCS lines, written and fsynced, and an audit entry (`type: revocation`) goes through an `AuditSink`. The effect is applied in memory first. If the file or the audit write fails, the registry is poisoned: every read refuses, so all effects stop and a revoked one never stays alive. At open, every line is replayed. A torn, non-canonical, effect-free or unverifiable line refuses the open. |
| Replay trust | `RevocationLog::replay` | Revocations and disqualifications are applied without re-checking trust: they can only refuse more, and an anchor that has since rotated must not bring back what it revoked. A reinstatement is checked again against the attestor set, because it can lift a refusal. |
| Chain check | `verify_chain_live`, `BuiltinPdp::decide_live` | `verify_chain_owned`, then `any_disqualified(chain_principals(chain))`. |
| Minter | `Minter::mint_with_chain` | The authority input is `decide_live` over the chain, from the revocation source, at `now`. A refusal signs nothing (`MintError::Authority(code)`). The signed decision carries `capability_ids` (every link) and `principals`. |
| PEP | `dos_pep::Pep::execute` | Reads `revocation_epoch()` before row 21. Row 21 now also checks the signed `principals` (`disqualified`). After the spend it reads the epoch again. If the epoch moved, it repeats row 21 before the effect. A refusal there writes the `not_run` outcome, and the token stays spent. |
| Staleness | `dos_core::store::StalenessBound` | Wraps a replica (`RevocationFreshness::synced_at_ms`). `any_revoked` and `any_disqualified` refuse when `now - synced > bound` or the subtraction overflows. A sync time ahead of `now` is accepted. |
| Contract | `dos_core::store::RevocationSource` | Two new provided methods. `any_disqualified` defaults to `Ok(false)` for an empty list and `Err(Unavailable)` otherwise, so a source with no feed fails closed. `revocation_epoch` defaults to `Ok(0)`, which is correct only for a fixed source (owner item E-A1). `&T` forwards every method. |

Check order in the PEP: epoch read, then rows 1 to 20, then row 21 (revoked ids and the
token, disqualified principals, min epoch), then the obligations, the intent entry, the
spend, the epoch read, the re-check if the epoch moved, and the effect.

Why this is safe from a check-to-use race. Take a revocation R committed under the registry
lock. Either R is committed before the PEP's first epoch read, and row 21 sees it. Or R is
committed after that read and before the second one, so the epoch differs and the re-check
sees it. Or R is committed after the second read, which means it comes after the release
decision; nothing but the effect closure follows that read. The TLA+ model checks this
(`formal/revocation/RevocationRace.tla`): 170 states with no error. With the re-check
removed, TLC finds the counterexample (revoke between row 21 and the spend). The test model
`no_interleaving_runs_an_effect_after_the_revocation` (dos-kernel) injects the revocation at
each of the PEP's store calls in turn, using the real minter, registry and PEP.

## 3. Threat model

| Attacker | Attempt | Result |
|---|---|---|
| Delegate (subject of the target) | revoke its parent, block a revocation, undo one | Refused with `RevokerNotAncestor`. No notice needs its signature. No operation un-revokes. Its own signed reinstatement is not from an attestor. |
| Descendant / bystander / operator key | revoke | Refused with `RevokerNotAncestor`, because it issued no link at or above the target. |
| Forger | a notice claiming a holder's kid | The signature is checked against that link's key, so the notice is refused. |
| Single attestor / operator | disqualify or reinstate | Below threshold, so `AttestationInsufficient`. |
| Holder | back-date or post-date a notice | Has no effect: a revocation takes effect when it is appended. |
| Network partition / lagging replica | serve old state | `StalenessBound` refuses after the bound, so the PEP returns `revocation_unavailable` and the minter returns `store_unavailable`. |
| Failing disk or audit sink | lose a revocation | Effect first, then poison: every read refuses. |
| Torn or edited revocation file | drop a record | A torn tail, a duplicate, non-canonical bytes or an unverifiable reinstatement refuse the open. |
| Race | spend a minted token as a revocation lands | The re-check after the spend refuses (§2). |

## 4. What it does NOT do

- An operator with write access to the kernel's storage can delete whole records (cleanly
  cut lines) and restart. This is the same as deleting `spent.sqlite`. The audit log entry
  per record (with `record_sha256`) is the evidence, and owner-held replicas (workstream E)
  are the remedy. Local storage is not a root of trust.
- No transport or replication protocol. `RevocationRegistry::ingest` and `mark_synced` are
  the hooks, and the deployment supplies the authenticated feed.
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

## 5. Tests and proofs

- `crates/dos-authority/tests/revocation.rs` (26 tests: 20 unit tests and 6 proptests:
  exact cascade, no one below the target can revoke, log monotone, `fresh_enough` exact).
- `crates/dos-kernel/tests/revocation.rs` (13 tests: minter, registry, persistence,
  poisoning, staleness, the interleaving model).
- `crates/dos-pep/tests/revocation.rs` (9 tests: principals, the re-check, epoch failures).
- `formal/core-v2/Revocation.lean`: `revoked_no_allow_after_bound`,
  `disqualified_no_allow_after_bound`, `cascade_covers_descendants`, `disqualify_cascades`,
  `revocation_irrevocable`, `reinstate_never_revives`, `holder_accept_iff`,
  `bystander_cannot_revoke`, `delegate_cannot_revoke_upward`, `revocation_future_only`,
  `stale_refuses`, plus 4 witnesses. Lean exits 0, with standard axioms only.
- `formal/revocation/RevocationRace.tla` with three configs: safe, the no-re-check mutant,
  and reachability.
