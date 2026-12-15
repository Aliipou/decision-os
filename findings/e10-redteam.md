# E10 audit red team (PR #12, task/e10-audit)

Reviewer: red team agent (fresh), worktree `dos-wt/rt-e10`, branch `review/rt-e10`.

## Pass 1: hypotheses (written before reading design/e10-audit.md and status/e10-audit.md)

Ranked by expected impact.

| # | Hypothesis | Class |
|---|---|---|
| H1 | Rolling back the log AND the file anchor together to an earlier consistent state verifies clean, including in production mode if production detection can be bypassed. | rollback |
| H2 | An anchor (file or remote record) taken from another log with a valid chain prefix is accepted: the anchor is not bound to a log identity (log id / genesis / key), so a substituted log+anchor pair verifies. | substitution |
| H3 | Remote sink: a timeout or connection error is treated as success (fail-open), or the append is kept while the publish silently fails with no audited refusal. | remote failure |
| H4 | Remote sink: a partial / truncated response body or a 2xx with a non-JSON or empty body is accepted as an acknowledgement. | remote failure |
| H5 | Remote sink: an old acknowledgement (lower seq / older head) replayed by a lying sink is accepted, so the verifier trusts a stale head and misses truncation. | replay |
| H6 | Remote sink that lies (acknowledges a head that differs from what was sent, or reports a seq that does not match) is accepted. | lying sink |
| H7 | Production-mode detection bypass: production is decided by an env var or config flag that an attacker can unset, or the default when nothing is set is "dev", so a file-only anchor is accepted in a real deployment. Case/whitespace variants of the env value ("Production", "1 ", "prod") are not recognised. | config |
| H8 | Hard link created after the log is opened (between open and a later write) is not detected because the link count check only happens at open, or is only done on one of write/repair paths. | links |
| H9 | Rename race: the log path is swapped (rename another file over it) after the identity check; writes continue to the old handle or the lock is taken on a different file than the one written. TOCTOU between identity check and write. | TOCTOU |
| H10 | Symlink: the log path or the anchor path is a symlink to another log (or to a file outside the state dir); identity check follows it or a symlinked lock file locks a different identity. | symlink |
| H11 | Torn tail repair abuse: an attacker appends a crafted "torn" tail that repair truncates, removing valid trailing entries; or repair runs on a hard-linked file; or repair truncates past the anchored head without refusal. | repair |
| H12 | Import manifest forgery: an unsigned manifest, a manifest signed by an untrusted key, a manifest with a wrong key id, or a non-strict signature is accepted for --python-compat. | manifest |
| H13 | Import manifest replay: a valid signed manifest for log A (or for an earlier, shorter state of the same log) is accepted for log B / a truncated log. | manifest replay |
| H14 | `audit migrate` on a hostile oracle log (bad hashes, forked chain, giant lines, non-UTF-8, duplicate keys, path traversal in names) produces a "valid" Rust log, crashes, or overwrites the source / an existing destination. | migrate |
| H15 | Crash between append and anchor publish: after restart the log is ahead of the anchor and either verify reports tamper forever (DoS, S2) or the gap lets an attacker truncate unanchored entries without detection (expected / documented?), and the next publish does not cover the gap. | crash |
| H16 | `--python-compat` verification succeeds without anchor or manifest through a default/fallback path (e.g. an empty anchor file, an anchor file of size 0, or a missing manifest treated as optional). | compat |

## Pass 2: results

(filled in below after attacks)
