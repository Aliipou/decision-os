# Language policy

Owner decision, 2026-12-30.

> Rust is the default implementation language. Any additional language must justify its inclusion
> through measurable performance, ecosystem necessity, interoperability requirements, or a
> substantial reduction in system complexity.

**Other languages at the edge, Rust in the enforcement core.**

## Rules

1. Authorization, policy, consent, signing, enforcement, audit and the tool proxy are 100% Rust. No
   other language may make, change or skip a security decision.
2. Python is glue only: a thin SDK, an adapter for a framework that exists only in Python, research, or
   a second implementation for a differential test. Convenience is not a reason.
3. Go is allowed for a control plane, C or C++ for a native library or an OS interface. Each needs a
   written reason. Java and C# need a concrete ecosystem need.
4. A client in another language only speaks the protocol. It decides nothing.
5. No rewrite without a benchmark before and after and the old tests still passing. No proof is lost to
   a language change.
6. Fewer lines of Python is not the goal by itself. The system must get simpler, faster, or easier to
   prove.

`crates/dos-conformance/tests/language_policy.rs` checks rules 1 and 2 in CI: no other language in
`crates/*/src`, no embedded or started interpreter, and no new non-Rust file without a row in
`assurance/language-exceptions.csv`.

## Where each part lives

| Part | Language | Today |
|---|---|---|
| Delegation chain and call gate | Rust, Verus, Aeneas | Sluicegate `tcb/` (the one chain kernel); `dos-authority` until they are merged |
| Canonical form, signatures, manifest | Rust | `dos-core`, `dos-kernel` |
| Enforcement point and token store | Rust | `dos-pep`, `dos-store` |
| Policy | Rust | `dos-decision` |
| Consent | Rust, Verus | `dos-consent` |
| Tool and model proxy | Rust | `dos-exec`, `dos-llm`, `dos-gateway` |
| Audit and receipts | Rust | `dos-audit` |
| Economic rules (caps, exposure) | Rust | not built |
| Wire protocol for clients | written spec, then Rust | not written |
| Cloud control plane | Rust or Go | not needed yet |
| SDKs (Python, Go, Java, C#) | that language, thin | not built |
| Specification and models | Lean 4, TLA+ | `formal/` |

The parts already exist as `dos-*` crates. A second set of crates in Sluicegate would mean two copies
of each security rule, so Sluicegate keeps only the chain kernel.

## State on 2026-12-30

| Measure | Value |
|---|---|
| Python on the Decision OS runtime path | 0% |
| Rust in `crates/*/src` | everything except one HTML page |
| Python outside `oracle/` | 16 files, tests and tooling, listed in the exceptions file |
| Python in `oracle/` | frozen reference, removed in steps (PR #70 first) |
| Python in the Sluicegate product (`src/authgate`) | about 12,700 lines, about 8,700 of them on the decision path. This is the main work |

## Speed: what a call costs

Measured in CI (runs 52415092396 and 52448903013, medians on GitHub Linux runners).

| Step | Median |
|---|---|
| Policy decision | 1 to 4 µs |
| Canonical form | 2 to 3 µs |
| Sign a decision | about 20 µs |
| Verify one signature | about 53 µs |
| Enforcement point, stores in memory | about 85 µs |
| Spend a token on disk (SQLite) | 110 to 165 µs |
| **Write one audit entry safely to disk** | **0.8 to 1.1 ms, twice per allowed call** |
| Whole allowed call | 2.1 to 3.3 ms |

There is no Python in this path. The likely bottleneck is waiting for the disk, so the next gain comes
from fewer disk syncs, not from another language.

| Target for the median | |
|---|---|
| First step | under 2 ms |
| Optimized | under 1 ms |
| Ambition, not promised | about 0.5 ms |

p50, p95 and p99 are reported together. Every step keeps the rule that the intent is safely on disk
before the effect runs.

## Technology choices

- **SHA-256 stays.** For a 190-byte action it is as fast as BLAKE3 or faster (190 to 253 ns against 238
  to 260 ns), and the log format and proofs already use it.
- **SQLite and append-only files stay.** PostgreSQL comes only when more than one gateway must share
  state.
- **An async runtime only at the network edge.** The enforcement core stays synchronous, because that
  code is easier to prove.
- **gRPC, OpenTelemetry and Prometheus** come when a deployment needs them, outside the trusted core.
