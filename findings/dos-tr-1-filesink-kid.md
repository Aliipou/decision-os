
**Interaction with the gateway (PR #44 CI).** `rust/integrate` already carried a gateway-side
workaround from trusted-path PR #17: `dos-gateway`'s `PepSink` renamed `kid` to `decision_kid` and
refused any entry that already had `decision_kid` (to avoid a collision). With the PEP fix, every
intent arrives with `decision_kid`, so `PepSink` refused it and the gateway's trusted path was
`audit_unavailable` again (`model_proxy.rs`, `trusted.rs`). `PepSink` now passes entries to
`FileSink` unchanged; an entry that still carries `kid` is refused by `FileSink` (fail closed).
