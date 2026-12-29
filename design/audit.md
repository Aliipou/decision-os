# Design: audit (crate `dos-audit`)

## Goal

Implement `dos_core::store::AuditSink` as an append-only, hash-chained, signed log, plus a verifier that detects edits, inserts, deletes, reordering, forks and truncation. Closes DM-3 and DM-5 (U-CHAIN-LOG, U-AUDIT) for the Rust core. Same chain rule as `oracle/decision-os-min/decision_os_min/audit.py` so each side verifies the other's log.

## Format

One line per entry, the JCS bytes of the entry plus `\n`. The sink receives the entry JCS without `seq`, `prev_hash`, `entry_hash` (refuses an input that has any of those or `sig`/`kid`) and adds:

- `seq` (0, 1, ...), `prev_hash` (64 zeros for entry 0), `kid` (signer);
- `sig` = Ed25519, domain `audit-head`, over the JCS of the entry without `sig` and `entry_hash`;
- `entry_hash` = SHA-256 hex over the JCS of every field except `entry_hash` (so it covers `sig`). The oracle's rule is the same: hash all fields but `entry_hash`; `sig` and `kid` are just extra fields to Python.

## Two approaches

A. Signatures in a sidecar of signed heads only. B. A signature on every entry plus a signed anchor head. Choice: B. Per-entry signatures stop an attacker without the key from rewriting any entry and re-hashing the chain; the anchor catches tail truncation, which no chain alone can.

## Append

Under an exclusive lock on `<log>.lock` (`File::lock`, cross-process): if the log length differs from the cached one, re-read and check the last line (hash, seq, trailing newline) to get the head; build the entry, write the line in one `write_all`, `sync_all`; update cache; publish the head to the `Anchor` (default `FileAnchor`, signed head file `<log>.anchor`, atomic replace). Any failure is `StoreError::Unavailable`; a torn or corrupt tail makes every later append fail (fail closed) until an operator repairs it.

## Verifier

`verify_file(path, opts)`, strict by default: every line is canonical JCS, `seq == line index`, `prev_hash` links, `entry_hash` recomputed, signature present and valid under a `KeyStore`-trusted kid. Errors carry the line index and a stable kind: `Malformed`, `NonCanonical`, `SeqMismatch` (reorder, delete, insert, head deletion), `PrevHashMismatch`, `HashMismatch`, `BadSignature`, `MissingSignature`, `UnknownKey`, `PartialLine` (no final newline), `Truncated` (head older than anchor), `AnchorMismatch` (fork: anchor's entry has a different hash), `AnchorMissing`, `AnchorInvalid`.

`python_compat` accepts oracle logs: unsigned entries allowed (signatures verified if present), blank lines skipped, non-canonical lines, and the Python hash (ASCII-escaped `json.dumps`) as an alternative to the JCS hash (differs only for non-ASCII text, DM-3).

## Failure modes (each refuses)

Unwritable or locked log, anchor failure, corrupt tail, non-object or reserved-key input, non-canonical input (parse_strict), seq beyond 2^53-1, wrong or unknown key.

## Tests

Round trip; every tamper above (edit field, edit hash, rehash without key, reorder, delete middle, delete head, delete tail with and without anchor, fork, append garbage, partial line, wrong key); concurrent appends from threads and two sinks on one file; restart resume; a Python-style log verifies in compat mode and fails strict; Rust log re-parsed with `serde_json` and hash checked with the Python recipe when ASCII.

## Open

Domain `audit-head` is reused for entry signatures (payloads are structurally distinct); a dedicated `audit-entry` domain needs a `spec/sign.md` change. Anchor in a separate trust domain is deployment work.

## As built (changes since the first draft)

- No cached head: every append and `head()` re-reads the last line from disk under the locks (a cached head could be stale or swapped for a same-length file).
- `FileSink::with_lock_path`: every writer of one log must use one lock file, including the Python gateway (`<home>/locks/audit.lock`).
- The sink accepts a Python-written tail (same chain, ASCII-escaped hash) so Rust can continue an oracle log. Entries over 1 MiB are refused.
- Signatures: Ed25519 over the JCS of the entry without `sig` and `entry_hash`, domain `audit-head` (shared with the anchor; payloads are structurally distinct: an entry always has `prev_hash`, a head never does).
- Extra surface: `dos-audit verify` CLI; conformance area `audit` (16 vectors, answered by `dos-core-adapter`); Lean models in `formal/audit/`.
- Known limits: a key holder can rewrite log and anchor together; rolling both back to an older matching pair is undetectable with the file anchor alone (an external anchor closes it, E-A1); `python_compat` accepts unsigned entries; keys are checked at verify time, not entry time; no directory fsync after create or rename.

## After red team 2

- Append checks the log against the anchor (`Anchor::latest`) under the lock: equal head passes; a longer log must verify in full (strict, own key, anchored entry in place); anything else is refused. A non-empty log with no anchor is refused unless `adopt_unanchored(true)`, with one exception: a log of exactly one entry that verifies strictly under the sink's own key, the state a crash between the first entry's write and its anchor's publish leaves (FLAKE-01, `tests/crash_points.rs`). It gives an attacker nothing new: one who can delete the anchor can also empty the log, and an empty log with no anchor is continued anyway (E-A1).
- The tail check reads the last two lines and chains them; the tail read is capped at 4 MiB. Appends are written without append mode and rolled back with `set_len` if any later step (including the anchor publish) fails.
- Entries with U+2028, U+2029 or U+0085 are refused (Python `splitlines`). Default lock file: log path with extension `lock`.
- Verification: with an anchor demanded, a missing anchor is `anchor_missing`; unsigned entries after the anchored head are refused even in compat mode. CLI: `<log>.anchor` is used automatically.
## After the E10 decisions (2026-12-02), see `design/e10-audit.md`

- E-A1: `Anchor` is now the trait `AnchorSink` (the old name stays as an alias). Sinks: `FileAnchor` (dev only, warns once), `RemoteAnchor` (HTTP object store, feature `remote-anchor`, on by default), `TlogAnchor` (transparency-log client trait, mock-tested only), `MirroredAnchor` (external primary plus best-effort mirrors). External heads sign a `log_id`, so a head of another log is refused. `DOS_AUDIT_MODE=production` refuses to start with only the file anchor (`FileSink::open`, `decision-os proxy|mcp-proxy`). `audit verify --anchor-url` reads the external head and never falls back to the file.
- E-A2: the default lock file is derived from the canonical path and checked with `same-file` to be the opened file; a log whose hard-link count is above 1 refuses every append and torn-tail repair (checked on the handle under the lock). No `unsafe` (std `nlink` on Unix, `winapi-util` on Windows).
- E-A3: `verify --python-compat` refuses (exit 2) without `--anchor-file`/auto anchor, `--anchor-url` or `--import-manifest`. `decision-os audit migrate` turns a verified oracle log into a signed, anchored Rust log plus a signed manifest `<out>.import.json`.
- Remaining limits: the file anchor alone still cannot detect a joint rollback (documented by `h04_file_only_limit_is_documented`); the remote store must refuse lower seqs; no TLS client is built in; no real transparency log client exists.
