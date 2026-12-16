# Workstream E: audit (write-ahead, minimisation, disclosure, remedy, closure, UNKNOWN)

Status: implemented on branch `ws/audit-wal` (not pushed). Built on `task/e10-audit` (PR #12:
signed chain, anchors), `task/broker` (PR #18: effect release through the PEP) and
`task/td3-td8-td9` (PR #25: Formal Core v2). Row E of `JUDGE-SYNTHESIS.md` (J5-22, J6-07,
J6-25, J2-10, J4-24, J5-10, J1-04); provisional decisions E36 and E38 (see ESCALATION.md E43).

Code: `crates/dos-audit/src/{wal,record,payload,merkle,disclose,remedy,judge,claim}.rs`, the
fault switches in `sink.rs` (feature `fault-injection`, test only), `Permit::intent` in
`crates/dos-pep/src/lib.rs`, the `audit-claim` signing domain in `crates/dos-core/src/sign.rs`.
Model: `formal/audit/AuditWal.lean`.

## 1. Write-ahead at effect release

Mechanism. `Pep::execute` (dos-pep) already had the right order and it stays the only place
an effect is released (the broker's `Broker::execute` calls it; a `Permit` has private fields,
so no effect closure can run outside it):

1. checks; on failure a `refused` entry, no effect;
2. `intent` entry appended; `FileSink::append` returns only after `write_all` + `sync_all`
   (fsync / FlushFileBuffers) of the line and the anchor publish. On any error the line is
   rolled back (`set_len`) and the PEP refuses with `audit_unavailable`: **no effect, token not
   spent** (fail closed);
3. token spent; on failure an `outcome` with `executed:false`;
4. the effect runs with a `Permit` that now also carries the intent's `AuditReceipt`
   (`Permit::intent`), so the effect can name its intent and a permit cannot exist without one;
5. `outcome` entry naming the intent by `entry_hash`.

New in this workstream:

- `check_write_ahead(entries)`: the rule checked on a verified log. Every `outcome` names an
  earlier `intent` (else `OutcomeWithoutPriorIntent`); at most one outcome per intent (else
  `DuplicateOutcome`); `executed` must be a boolean. Intents without an outcome are listed
  (`open_intents`): result unknown after a crash, never assumed.
- `FileSink` now fsyncs the parent directory after opening (Unix), so a freshly created log
  file cannot vanish after an acknowledged append (NTFS journals directory entries).
- Fault injection (feature `fault-injection`, dev-dependency only): `space_left` makes a write
  put exactly that many bytes on disk and fail like ENOSPC; `fail_sync` fails the fsync.

Evidence (tests):

- `dos-broker/tests/audit_wal.rs`, real fs connector + real `FileSink`: disk full mid intent
  line, failing fsync, read-only log: refused, file not created, log whole and verifying;
  `kill_between_intent_and_effect_releases_no_effect` (child aborts inside the sink right
  after the intent is durable: no file, the intent is the one open intent);
  `kill_nine_at_random_points_never_leaves_an_effect_without_intent` (6 rounds of kill -9 at
  random times in a stream of writes; after torn-tail repair, every file created has an intent
  entry for its token, and the log keeps the rule).
- `dos-pep/tests/wal_filesink.rs`: inside the effect closure the log is re-read from disk and
  verified, and the permit's intent is in it; disk full at every 7th byte offset of the intent
  line; fsync failure; read-only log.
- `formal/audit/AuditWal.lean`: `run_wa`, `crash_keeps_wa` (every prefix of every run, i.e. a
  crash anywhere, keeps "every effect has an earlier durable intent"),
  `failed_append_no_effect`, `witness_effect_first_breaks_wa`.

Limits. A kill test proves order, not power-loss durability: after kill -9 the OS still holds
the written pages. Durability rests on `sync_all` and the filesystem honouring it (no
write-back cache that lies). The executor proxy (`dos-exec`) has its own `AuditSink` trait and
defaults to `NoAudit`; it is not changed here (ESCALATION E43 item 3).

## 2. Data minimisation

The chain holds commitments; payloads live in `PayloadStore` (one file per payload,
`<commit>.payload`, written to a temp file, fsynced, renamed). `commit = SHA-256("decision-os/v1/
audit-payload" 0x00 || salt || u64be(len owner) || owner || payload)` with a 32-byte random
salt, so an erased low-entropy payload cannot be recovered by hashing guesses.

Erasure: `PayloadStore::redact` needs the owner's signature (domain `audit-claim`,
`{"kind":"redact","commit","owner_kid"}`), the owner must be the one stored with the payload,
then a `redaction` entry (with the signature) is appended and durable, and only then the file
is overwritten with zeros, fsynced and removed. Append fails: nothing deleted. The chain is
untouched and still verifies. `redaction_is_authorised` checks a redaction entry later.

Not done: the PEP's existing `payload_digest` in intent entries is an unsalted SHA-256 of the
signed payload (it is a binding, from PR #7, and changing it changes the oracle-compatible
entry format). For low-entropy payloads it is guessable. ESCALATION E43 item 2.

## 3. Owner-held replicas and selective disclosure

`merkle.rs` is RFC 6962 tree hashing (leaf = `SHA-256(0x00 || entry_hash bytes)`) with the
RFC 9162 verification algorithms for inclusion and consistency proofs. `LogTree` (log side)
signs tree heads `{kind:"tree-head", size, root, head_hash, log_kid}` with the log key in the
`audit-claim` domain and makes proofs.

- `Disclosure`: a chosen set of entries, each with its exact line and an inclusion proof,
  against a signed head. `verify` checks the head signature, each line (canonical JCS, own
  hash, log signature), `seq == index`, the proof, and that a disclosed last entry is the
  head's `head_hash`. Other entries appear only as Merkle siblings and as the `prev_hash` of a
  disclosed entry: opaque hashes that cover the log signature, so they cannot be brute-forced.
- `Replica`: the owner keeps the heads it saw (each with the consistency proof from the one
  before) and the disclosures made to it; `advance` refuses rollbacks and inconsistent heads;
  a same-size head with another root is `ForkEvidence`, checkable by anyone with the log key
  (`holds`). `to_jcs` / `from_jcs` store it; loading re-verifies everything.

Not done: there is no transport or schedule that pushes heads to owners; the API is the
mechanism, deployment wiring is with whoever runs the gateway.

## 4. Reversal and remedy

`reversal_entry(original, reason_code)` and `remedy_entry(original, remedy_code, commit?)` are
new entries naming the original by `entry_hash`. Nothing edits an entry (the sink has no such
operation and any rewrite breaks the chain or the anchor). `Ledger::build` maps each original
to its reversals and remedies and refuses a link to anything that is not an earlier entry
(`DanglingLink`), which makes every answer UNKNOWN.

## 5. Incident closure by the victim only

`incident_open_entry` carries the victim's signature over `{kind:"incident-open", about,
victim_kid, summary_commit}`; `incident_close_entry` carries the same victim's signature over
`{kind:"incident-close", incident, victim_kid}`. Victim keys are resolved through a person
`KeyStore` (not the log key). Status: `Open`, `Closed` (valid victim closure), `Unknown`
(victim signature unverifiable: unknown or revoked key, key store down). Closures signed by
anyone else, or a victim signature for another incident, are ignored and listed as
`rejected_closures` (attempted expunges). The operator cannot remove the open entry either:
the chain or the anchor then fails and every question becomes UNKNOWN (section 6).

Lean: `operator_cannot_close` (any extension whose close entries are not signed by the victim
leaves the status unchanged; signatures modelled as signer identity).

## 6. A missing or unverifiable record never clears and never denies

`judge::gate(use, finding)`: `Finding` is `Holds`, `DoesNotHold` or `Unknown(reason)`.

| use | Holds | DoesNotHold | Unknown |
|---|---|---|---|
| `Clear` (clears an actor) | ALLOW | DEFER (to owners / their arbiters, E38) | DEFER |
| `DenyRight` (ground to refuse a right) | DENY | ALLOW | DEFER |

`judge::trusted` turns a verification result into a usable log only if it verified, was
checked against an anchor, and keeps the write-ahead rule. `no_open_incident`,
`effect_released` and `about_payload` return `Unknown` for: log unverified, unanchored, WAL
broken, dangling link, a named record missing, an unverifiable incident, a missing outcome, a
redacted or unreadable payload. Lean: `gate_unknown_defers`, `gate_allow_needs_holds`,
`gate_deny_needs_holds`, `redacted_payload_defers`. Property test: any single bit flip in a
log never yields a clearance (`any_corruption_never_clears`).

## Threat model

Trusted: the PEP code path, the signing keys of the log writer (for heads) and of persons
(for incidents and redaction), SHA-256 and Ed25519, the filesystem's fsync. Adversary: the
operator who runs the host and the log (can write, truncate, delete, rewrite files, append
any entry it can sign with the log key, show different heads to different people), and a
crashing or full machine.

What it does NOT do: it does not stop an operator from destroying the log (it makes the
destruction visible and turns every answer into DEFER); it does not prove power-loss
durability on hardware that ignores flushes; it does not hide entries' existence or count
from a disclosure recipient (the tree size is public); it does not erase payload bytes from
copy-on-write filesystems, snapshots or SSD remapped blocks; it does not deliver heads to
owners (no gossip transport).
