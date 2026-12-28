# Oracle locks

Policy and pins for the frozen oracles that must not live under `oracle/` (KNOWN_GAPS OR-1).

| File | Used by | Differs from the oracle's own file by |
|---|---|---|
| `sluicegate-deny.toml` | `oracle-sluicegate-ci.yml`, job `supply-chain` | one time-boxed ignore, RUSTSEC-2026-0573 (E9), expires 2026-12-29 |

Rules: an exception needs a reason and an expiry date. `scripts/check-oracle-lock-expiry.sh`
fails when a date has passed, so an exception cannot be forgotten.
