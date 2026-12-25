# DOS-TR-1: the PEP could not run any effect over the real audit sink

Found by trace refinement checking (verif-methods-lab, `decision-os/patches/trace-refine.patch`).

**Bug.** `dos-pep`'s `audit::intent` wrote a `kid` member (the key id of the signed decision).
`dos-audit`'s `FileSink` (the only production `AuditSink`) reserves `seq`, `prev_hash`,
`entry_hash`, `sig` and `kid` for its own chain and signing key, and refuses any entry that
already carries one of them. So over `FileSink`, every permitted call stopped at the audit
intent and was refused as `audit_unavailable`. It failed closed, but it denied service to every
call. The PEP's unit tests use an in-memory sink, which reserves nothing, so they missed it.

**Reproducer.** `crates/dos-pep/tests/finding_pep_filesink_kid.rs`, copied unchanged from the lab
patch. Before the fix it fails:
`valid ALLOW refused over FileSink: AuditUnavailable (audit Err(Unavailable))`.

**Fix (lead's decision).** The PEP member is renamed to `decision_kid`. `FileSink` keeps its
reservation, which protects the sink's own key-id field. No conformance vector, oracle file or
spec text refers to the intent entry's `kid`. The Lean PEP model (`formal/pep`) and the
refinement (`verif/pep-refine`) do not model audit field names.

**Follow-up.** `verif/pep-refine` on `refine/pep` has a verbatim pre-refactor copy of the PEP
(`crates/dos-pep/tests/gate_equiv/reference.rs`) that writes `kid`. When `refine/pep` is rebased
onto this fix, that reference copy must take the same rename, or the byte-for-byte audit
comparison in `gate_equivalence` will differ.

**Interaction with the gateway (PR #44 CI).** `rust/integrate` already carried a gateway-side
workaround from trusted-path PR #17: `dos-gateway`'s `PepSink` renamed `kid` to `decision_kid` and
refused any entry that already had `decision_kid` (to avoid a collision). With the PEP fix, every
intent arrives with `decision_kid`, so `PepSink` refused it and the gateway's trusted path was
`audit_unavailable` again (`model_proxy.rs`, `trusted.rs`). `PepSink` now passes entries to
`FileSink` unchanged; an entry that still carries `kid` is refused by `FileSink` (fail closed).
