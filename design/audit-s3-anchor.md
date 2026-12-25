# Design note: S3 Object Lock anchor sink for the gate's audit log (E-GU-2)

Status: design only, no code. Owner decision 2026-12-25 (ESCALATION E-GU-2). Ties to E10
E-A1: production must not rely on a file-only anchor.

## Goal

The gate host's admin can rewrite anything on the gate host, including `audit.jsonl` and its
`FileAnchor`. The owner accepted "admin on the gate host bypasses the gate" as a residual
risk only if the audit trail survives that admin. So every audit entry (or its signed chain
head) must also land in a store that admin cannot delete, overwrite or shorten.

Decision: **AWS S3 Object Lock in COMPLIANCE mode** (not governance), in a **separate AWS
account with a different admin** from the gate host and from the cloud account the agent
works on. In compliance mode no user, including that account's root, can delete a locked
object version or shorten its retention before it expires.

**Release is blocked** until the release-gate test below passes against real AWS.

Residual, stated: closing the whole AWS account that holds the bucket is still an escape
(account closure removes the data after AWS's post-closure period). Mitigations outside this
design: AWS Organizations SCP that denies `account:CloseAccount` from the account's admin,
and monitoring for closure events. The admin of that separate account must not be the gate
host's admin and must never be an agent.

## Approach 1: anchor only (chain heads)

Implement `dos_audit::Anchor` as `S3Anchor`: `publish(head)` writes the signed head; `latest()`
reads the newest one. Small, fits the existing trait, and closes truncation and rollback
(E-A1). It does not keep the entries themselves: an admin who rewrites the local log is
detected (the chain no longer matches the remote head) but the content of what they removed
is lost.

## Approach 2: entries plus heads (chosen)

Each entry line, once durable locally, is also written as its own object, and the signed
head after it is published as the anchor. Detection and the content survive.

Cost: one PUT per entry (or per batch, below). Acceptable for a gate's call rate; batching
caps it.

## Layout

Bucket: `dos-audit-<deployment>` in the separate account, versioning on (required by Object
Lock), Object Lock enabled at creation, default retention COMPLIANCE, `R` days (owner picks;
proposal 400 days, longer than any incident review cycle).

Keys (never reused, so no overwrite is ever needed):

```
<log-id>/entries/<seq, 20 digits zero-padded>-<entry_hash>.json   one entry line, bytes as written
<log-id>/heads/<seq, 20 digits>-<entry_hash>.json                 signed head {seq, entry_hash, kid, sig}
```

`<log-id>` = hex of the audit verifying key (one log per key). Batch mode (optional): one
object per N entries or T seconds, key `<log-id>/batches/<first seq>-<last seq>-<hash of the
batch>.jsonl`, followed by the head of its last entry.

Every PUT sets `x-amz-object-lock-mode: COMPLIANCE` and
`x-amz-object-lock-retain-until-date` explicitly (do not rely only on the bucket default),
plus `Content-MD5` / a SHA-256 checksum.

`latest()`: list `<log-id>/heads/` and take the highest seq whose signature verifies under
the log's key. A head that does not verify is ignored and reported.

## Write path and failure handling

- `FileSink::append` already calls `Anchor::publish` after the entry is durable and fails
  closed on error. `S3Anchor` keeps that: if the PUT of the entry or head fails, `append`
  returns an error and the gate refuses the call (audit unavailable). Same rule as today.
- Latency: the PUT is on the call path. A bounded local spool (write-ahead, like
  `<log>.pending`) with an asynchronous uploader is a later option; if used, the gate must
  refuse new calls when the spool exceeds a small bound or age, so the remote copy cannot
  fall arbitrarily behind.
- Clock: retain-until is computed from the host clock; a host admin could set it far in the
  future (harmless) but not shorten a lock already placed.

## Credentials: a put-only role

The gate (user `dos-gate`) gets credentials for one IAM role in the audit account, allowed
only:

- `s3:PutObject` on `arn:aws:s3:::dos-audit-<deployment>/<log-id>/*`
- `s3:PutObjectRetention` (needed for the explicit retention header; compliance mode cannot
  be shortened by anyone, so this cannot weaken a lock)
- `s3:GetObject`, `s3:ListBucket` (prefix-limited) for `latest()`

Explicitly denied (bucket policy, so it holds even if the role policy is widened):
`s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:PutBucketObjectLockConfiguration`,
`s3:BypassGovernanceRetention`, `s3:PutBucketPolicy`, `s3:PutLifecycleConfiguration`,
`s3:PutBucketVersioning`.

Credential delivery: short-lived STS credentials from the gate host's instance role assumed
cross-account, or a credential file passed with `LoadCredential=` exactly like the backend
token (root-only at rest, readable only by the gate unit). The agent never sees them.

The gate host's admin can read these credentials too. That is fine by design: the role can
only add objects.

## Release-gate test

Must pass before the gate is released (owner condition). Two parts.

### CI stand-in: MinIO with object lock

MinIO supports S3 Object Lock in compliance mode. A CI job starts MinIO, creates the bucket
with object lock, a put-only user (policy above) and a "gate host admin" user (whatever the
gate host could hold: the put-only key, plus full rights on the gate host's own files), then:

1. Write 91 entries through the real `FileSink` + `S3Anchor`.
2. With the gate role, try: `DeleteObject` (latest version), `DeleteObject` with a
   `versionId`, overwrite the same key, `PutObjectRetention` with an earlier date,
   `PutObjectLegalHold off`, `PutBucketLifecycle` expiring everything, `PutBucketObjectLockConfiguration`.
   Every call must fail; the 91 entry versions and heads must remain byte-identical.
3. As root on the gate host: rewrite `audit.jsonl` and its `FileAnchor`, then run
   `decision-os audit verify` against the remote heads: it must report the mismatch.
4. Control: a bucket in GOVERNANCE mode with a user holding `s3:BypassGovernanceRetention`
   CAN delete (shows the test detects a deletion), and the compliance bucket's MinIO root
   user cannot delete a locked version.

MinIO is a stand-in: it shows the client and policy logic, not AWS's enforcement.

### Manual owner step on real AWS

The same steps 2 and 4 against the real bucket in the separate account, with (a) the gate
role and (b) the gate host's own admin credentials, plus an attempt by the audit account's
root to delete a locked version (must fail in compliance mode). The owner records the date,
account id (redacted), and the command output in `status/` before release.

## Not covered

- Account closure of the audit account (stated residual above).
- An admin who stops the gate from writing at all: then calls fail closed (audit
  unavailable) or, if the admin also replaces the gate binary, nothing is written. The
  remote log shows where it stopped; it cannot show what happened after.
- The entries' content is what the gate wrote; a compromised gate can lie from the start.
