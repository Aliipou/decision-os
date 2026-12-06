# Design: E10 audit decisions (E-A1, E-A2, E-A3)

Owner decision 2026-12-02 (ESCALATION.md E10). Crates touched: `dos-audit`, `dos-cli` only.

## Goal

1. **E-A1** Pluggable anchor. Trait `AnchorSink` (publish, read latest). Implementations: file (dev only, warns), remote store (HTTP PUT/GET, feature `remote-anchor`), transparency-log adapter (Rekor-style client trait, mock-tested). Production mode refuses to start with only the file anchor. With an external anchor, rolling back log and file anchor together, or substituting another log's pair, is detected (tests a02b, a03b, h04 un-ignored under that configuration; a new test keeps the file-only limit documented).
2. **E-A2** The lock follows the file, not the spelling of its path; a log with more than one hard link is refused (at open and on every append). Dependency `same-file` (Unlicense/MIT, BurntSushi), plus `winapi-util` on Windows for the link count (already a dependency of `same-file`). No `unsafe`. Test h07 un-ignored.
3. **E-A3** `--python-compat` refuses unless an anchor (file, remote) or a signed import manifest is supplied. `decision-os audit migrate` turns a verified oracle log into a signed, anchored Rust log plus a signed import manifest. Test a04 asserts the CLI refusal.

Out of scope: TLS in the built-in HTTP client (no vetted HTTP or TLS client is in the workspace; see below), a real Rekor service, S3 SigV4 signing, the Python gateway.

## E-A1: anchor sinks

Approach A: keep one `Anchor` and add a URL inside `FileAnchor`. Approach B: a trait with several sinks, a config that picks them, and a mode. Choice: B (the decision asks for it, and the trust domain of the anchor becomes an explicit deployment choice).

- `AnchorSink` (the old name `Anchor` stays as a re-export): `publish(&Head)`, `latest() -> Option<Head>`.
- `FileAnchor`: unchanged format (`<log>.anchor`); constructing one prints a one-time warning (`dev only`).
- External heads carry a log identity: signed payload JCS `{entry_hash, kid, log_id, seq}` under `Domain::AuditHead` (structurally distinct from an entry, which always has `prev_hash`, and from the file head, which has no `log_id`). A head with another `log_id`, kid or a bad signature is refused, so a head from another log signed with the same key is not accepted.
- `RemoteAnchor` (feature `remote-anchor`): PUT the signed head to the configured URL, GET it back. Transport is a trait (`HttpTransport`); the built-in one is plain HTTP/1.1 over `std::net` (no new dependency), 5 s timeouts, response capped at 64 KiB, chunked or redirect responses refused, optional bearer token. Plain HTTP is allowed only to a loopback host unless explicitly allowed, because a man in the middle could replay an old signed head; for S3 Object Lock or another host, run a TLS-terminating sidecar on loopback or plug in a TLS transport. 404 means no head yet; any other non-2xx, malformed or oversize answer is an error (fail closed).
- `TlogAnchor<C: TlogClient>`: `upload(body)`, `search(kid)`, `get(uuid)` (Rekor's shape: upload an entry, search the index by key, fetch entries). `latest` = the highest seq among entries that verify for this key and log id; two different hashes at the highest seq is an error (fork). Replaying an old head into the log cannot lower the result. Only a mock client exists; a real Rekor client is NOT built or run.
- `MirroredAnchor`: a primary (external, authoritative for `latest` and fatal on publish failure) and mirrors (the file anchor, best effort, for offline checks).
- `AnchorConfig` (`from_env`: `DOS_AUDIT_MODE=dev|production`, `DOS_AUDIT_ANCHOR_URL`, `DOS_AUDIT_LOG_ID` (default: the URL), `DOS_AUDIT_ANCHOR_TOKEN`, `DOS_AUDIT_ANCHOR_ALLOW_REMOTE_HTTP=1`). `FileSink::open` uses it, so every opener (gateway, ui, cli) obeys it. Production with no external anchor, an unknown mode value, or a URL in a build without `remote-anchor` is an error: the sink, and so the proxy, does not start. `decision-os proxy|mcp-proxy` check it first and say why.
- Verification: `audit verify --anchor-url URL [--log-id ID]` (or the env) reads the head from the external anchor; unreachable or missing is a failure, never a fallback to the file.

Failure modes, each refuses: production with only the file anchor; remote unreachable, 5xx, bad body, wrong log id, wrong kid, bad signature (append and verify); publish failure (the append returns Err and the entry leaves the log, see below); tlog fork at the max seq; https or non-loopback http URL without the opt-in; unknown mode string; `verify` with no anchor at all (below).

### Verify without an anchor (E10-RT1)

`dos-audit verify` and `decision-os audit verify` used to print a warning and exit 0 when no trust root was found. Deleting `<log>.anchor` after truncating the log is exactly that case, so it was a bypass. Now a missing anchor (no `<log>.anchor`, no `--anchor-file`, `--anchor-url`/env or `--import-manifest`) exits 1 with a message naming `--no-anchor`; `--no-anchor` is the explicit opt-out (chain and signatures only, truncation not checked, a warning says so). An empty log without an anchor is refused too (a wipe looks the same). The library `verify_file` keeps `anchor: None` as an API choice (conformance vectors use it); the CLI is the operator entry point and refuses.

### A publish whose outcome is unknown (E10-RT2)

A publish error is ambiguous: the remote may have stored the head and lost the reply. The old code always cut the entry with `set_len`; when the remote had stored it, the anchor sat at h+1 over a log at h, and every later append was refused as truncation: a permanent lockout from one lost reply.

Approaches. A: keep the entry in the log after any publish error and re-publish on the next append (the red team's suggestion). It breaks the existing contract "Err means no entry in the log" (tests `h06a`, `h06b`, `mirror_failure_is_tolerated_primary_failure_is_not`, which may not be edited), so a caller that skipped the effect would find a signed ALLOW for it. B: take the entry out of the log as before, but first save it, synced, in `<log>.pending`; on the next append, restore it only if the anchor proves it was stored. Choice: B. It keeps the contract when the remote did not store the head, and never locks out when it did.

Reconciliation, under the lock, before every append:
- anchor == local head: continue.
- log ahead of the anchor (an older writer, or a pending copy that could not be saved): the whole log must verify strictly under the sink's own key with the anchored entry in place; then the local head is published again (the anchor catches up), then the append proceeds.
- anchor exactly one entry ahead (seq == next seq): restore `<log>.pending` only if it is one line whose seq is the anchored seq, whose `prev_hash` is the local head, whose `entry_hash` equals the anchored hash, and the log plus that line verifies strictly under the own key against the anchor. Then append the line, fsync, delete the pending file.
- anything else (anchor further ahead, no pending file, another or a malformed pending entry, a fork at the same seq, a wiped log): refused, as before.

The pending file sits next to the log, so whoever can write that directory can plant something at its name (red-team round 2). Rules (R2-1, R2-2):
- A failed publish always takes the entry out of the log and returns Err, even if the pending copy cannot be saved (fail closed; the old "keep the entry if saving fails" path broke "Err means no entry").
- Nothing is written, truncated or followed through a planted name. An existing `<log>.pending` is removed only if the name is not a link (`symlink_metadata`) and its handle, opened without following reparse points (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows), is a regular file with exactly one link that is the same file as the name. A directory, symlink (dangling or not), junction or hard-linked file is refused and left in place. The new file is created with `create_new` (fails on any existing entry) and checked again on its handle before writing.
- Reading for a restore applies the same checks on the handle and caps the size; removal after a restore or a successful append uses the same check (a planted entry is left alone).
- Residual: with something planted at `<log>.pending`, a publish that the remote stored but reported as failed cannot be saved, so the anchor ends one entry ahead and appends are refused until the planted entry is removed and the operator restores the log. That needs write access to the log directory, which can already delete the log; the outcome is a refusal, never a silent gap.

Why truncation detection is not weakened: the only thing ever added back is a line whose hash the anchor already committed to (a hash preimage of the anchored head) and which chains onto the local head, so it is exactly the entry the anchor holds. An attacker who truncates one entry and leaves it in `<log>.pending` only gets the true entry restored; one who truncates more, or offers any other line, is refused. Why no lockout: if the remote stored the head, the pending copy is there (it is synced before the log is cut; if it cannot be saved, the entry stays in the log and the next append takes the "log ahead" branch). A crash between the two writes leaves the entry in the log or in the pending file, never in neither.

Accepted residuals: (1) when the remote did store the head, the restored entry is a record of a call whose append returned Err, so the effect was skipped although the log shows the decision; the log then says "decided", not "executed". (2) If the remote applies a lost PUT later than our next successful publish at the same seq (a delayed write overtaking a newer one), anchor and log fork and appends are refused; the remote store must refuse a PUT whose seq is not greater than the stored one (already required above for replays). (3) A verifier run between the failed publish and the next append reports `Truncated`, which is true of the file at that moment; the next append repairs it.

Accepted residual: a key holder who also holds write access to the remote object can PUT an old signed head (the store must refuse lower seqs, e.g. a small anchor service or per-seq write-once keys); the transparency-log anchor does not have this gap.

## E-A2: file identity

Approach A: lock the log file itself. On Windows `File::lock` is a mandatory whole-file lock, so verifiers and the Python reader would fail during appends; a byte-range lock needs `unsafe`. Approach B: keep the lock file, derive its default name from the canonical path (symlinks, `.`/`..`, case resolved), check with `same-file` that the canonical path and the opened handle are the same file, and refuse a log whose hard-link count is not 1 (std `nlink` on Unix, `winapi_util::file::information().number_of_links()` on Windows). With one link and a canonical name, one file has one lock file. Choice: B. The link count is checked on the handle at open and again under the lock on every append (a link made after open is caught before the next write).

`with_lock_path` (shared with the Python gateway) is unchanged; the hard-link refusal still applies.

## E-A3: compat needs a trust root

- `verify --python-compat` without `--anchor-file`/auto `<log>.anchor`, `--anchor-url` or `--import-manifest` exits 2 with a reason.
- Import manifest: one JCS line `{entries, kid, kind:"dos-audit-import", sig, source_head, source_sha256}`; signature `Domain::AuditHead` over the JCS without `sig`. As an anchor it pins head `(entries-1, source_head)`.
- `decision-os audit migrate <oracle-log> --key-file <k> --out <new-log>`: verifies the oracle log in compat mode (unsigned allowed, chain and hashes checked), refuses a non-empty `--out`, writes the manifest `<new-log>.import.json` (also usable to verify the old log), then appends an `import` record (source hash, entry count, head) followed by every oracle entry's own fields (without `seq`, `prev_hash`, `entry_hash`, `kid`, `sig`) through a `FileSink` with the configured anchor. The result verifies strictly; compat is no longer needed.

## Tests (written first, seen failing)

- redteam2: `h04`, `a02b`, `a03b` under an external anchor (local HTTP test server), un-ignored; `e_a1_file_only_rollback_limit` documents the file-only limit; `h07` (hard link refused at open and append, chain intact), `a04` (CLI compat refuses without a trust root).
- `anchor_sinks.rs`: production refuses file-only; unknown mode; remote round trip; remote 500, garbage, wrong log id, unreachable fail closed; https and non-loopback refused; mirror publishes file too; tlog mock: max seq wins, replayed old head ignored, fork refused, foreign log id ignored; sink with remote anchor refuses appends after a rollback.
- Red-team round 1 (E10-RT1, E10-RT2): `tests/redteam_e10_audit.rs` (the red team's repros, unchanged), `tests/e10_rt_fixes.rs` (missing anchor refused and `--no-anchor` opt-out; publish ok; publish error before store; log ahead re-published; forged entry ahead refused; publish error after store restored; anchor ahead still refused with no, wrong, malformed or non-chaining pending entry; pending entry under another key refused), `dos-cli/tests/e10_rt1_no_anchor.rs`.
- Red-team round 2 (R2-1, R2-2): `tests/redteam_e10_r2_pending.rs` (repros, unchanged), `tests/e10_r2_pending_fixes.rs` (planted directory, hard link, symlink incl. dangling (skipped where the account cannot create symlinks), junction (Windows); stale regular pending replaced; hard-linked pending refused on the read path).
- dos-cli e2e: `migrate` round trip (strict verify passes, compat with manifest passes, compat without anything refused), migrate refuses a tampered oracle log and an existing output; `proxy` in production mode without an external anchor exits 2.
