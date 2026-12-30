# Decision OS

Security infrastructure for AI agents. A kernel signs a decision bound to one exact
action, an executor runs the effect only with that decision and a one-time token, and
every outcome goes into one tamper-evident audit log. A gateway puts this in front of
every MCP server and model API an agent uses.

This is the Rust implementation. The older Python implementations are kept in `oracle/` as a
frozen reference.

**Status, 2026-12-30: under development, not ready for production.** Known security problems are
still open; see [Open problems](#open-problems).

## How a call is checked

```text
agent -> gateway -> policy, consent, authority -> kernel signs one decision
      -> enforcement point: verify, check expiry, spend the token once, write the audit log
      -> run the effect
```

- A check can only refuse or narrow. Only an explicit, signed grant can allow.
- If a part fails, the call is refused.
- This is the trusted path. It is not the default yet: start `mcp-proxy` with `--path trusted`.

## What is verified

Measured on `rust/integrate` @ `40b281a`. Each number comes from a CI run you can open.

| Check | Result |
|---|---|
| Tests ([run](https://github.com/Aliipou/decision-os/actions/runs/52677888321)) | Linux 809 passed, Windows 806 passed, 0 failed, 10 ignored on each. macOS had not finished |
| Lean proofs of the design ([run](https://github.com/Aliipou/decision-os/actions/runs/52677888472)) | 915 theorems, no `sorry`, standard axioms only |
| Kani on the real Rust code (same run) | 20 of 20 bounded harnesses verified |
| Conformance vectors | 795 files |
| Bypass attacks against the gate as its own Linux user ([run](https://github.com/Aliipou/decision-os/actions/runs/52677888298)) | passed |

The Lean theorems are about a model of the design. The Rust code of the enforcement point, the
authority chain and the consent gate is also proved, but on branches that are not merged yet. No
layer is finished from model to shipped code.
**[Proof status, layer by layer](docs/PROOF_STATUS.md)** shows what is done and what is missing.

## Speed

One tool call at a time through the real gateway, on GitHub's Linux runners (commit `384128b`,
[run](https://github.com/Aliipou/decision-os/actions/runs/52415092396) and
[repeat](https://github.com/Aliipou/decision-os/actions/runs/52448903013)). The range covers six
runner jobs on three CPU types.

| Path | Median time per call |
|---|---|
| Trusted path, allowed | 2.1 to 3.3 ms |
| Trusted path, denied | 0.8 to 1.2 ms |
| No gateway | about 0.03 ms |

Most of the time probably goes to writing the audit log safely to disk; this has not been
profiled. Many calls at once have not been measured.

## Open problems

- The default MCP path forwards a call without the enforcement point. PR #60 fixes this.
- Revocation is a stub on the trusted path. PRs #38 and #64 add it.
- The signed delegation chain is not used for real effects yet.
- Some model-API answers can carry a tool call past the policy check. PR #61 is the fix.
- An agent with direct access to the machine can go around the gateway. Run the gate as its own
  user ([guide](docs/gate-setup.md)). An OS sandbox is in PR #37.

More: [`spec/KNOWN_GAPS.md`](spec/KNOWN_GAPS.md), [`ESCALATION.md`](ESCALATION.md) and the open
pull requests.

## Documentation

- [Project guide](docs/PROJECT.md): the rules, every part with its numbers, and the open work
- [Proof status](docs/PROOF_STATUS.md)
- [All documents](docs/INDEX.md)
- [`RUST_REWRITE.md`](RUST_REWRITE.md) is the plan, and [`CLAUDE.md`](CLAUDE.md) describes how work is done

## Layout

| Path | What |
|---|---|
| `oracle/decision-os-min/` | The Python kernel, executor and gateway (shipped as `decision-os-min`). Frozen reference. |
| `oracle/sluicegate-py/` | sluicegate: capability authority, Rust TCB, Lean and TLA+ models. Frozen reference. |
| `oracle/contracts-spec/` | The Authority Enforcement Profile (AE-1..AE-10) and its conformance suite. Frozen reference. |
| `spec/` | The normative spec. `spec/KNOWN_GAPS.md` lists every gap found in the oracles and what Rust must do instead. |
| `conformance/` | Language-neutral test vectors and the runner that checks any implementation against them. |
| `crates/` | The Rust implementation: 16 `dos-*` crates, listed in the [project guide](docs/PROJECT.md#3-the-parts). |
| `formal/` | The Lean and Rocq models. |
| `docs/` | `docs/INDEX.md` maps all documentation, including the oracles' own. |

## The `decision-os` command (`dos-cli`)

```text
decision-os install | uninstall | status [--client <id>]... [--project <dir>] [--home <dir>] [--dry-run]
decision-os mcp-proxy --home <dir> --client <id> --server <name> -- <mcp server command...>
decision-os approvals | approve <id> [--always] | deny <id> [--always] [--home <dir>]
decision-os keygen <key-file>
decision-os proxy --key-file <f> [--policy <toml>] [--audit <log>] [--client <name>] -- <mcp server command...>
decision-os audit verify <log> --key <pubkey-hex> [--anchor-file <p>] [--python-compat]
```

`proxy` sits between an MCP client and a server, gates every `tools/call` and `resources/read` with the gateway policy (`dos-decision`), and writes every outcome to the signed, hash-chained audit log before any effect (`dos-exec`, `dos-audit`). An `Ask` is written to `<home>/approvals/` and waits (policy `ask_timeout_seconds`) for `decision-os approve <id>` or `deny <id>` (`decision-os approvals` lists them); an approval is single use and bound to the exact call (`--always` remembers "allow" or "deny" for that server and tool in `<home>/learned.json`; a deny rule in the policy still wins), and an unanswered one expires and is refused. If the log cannot be written the call is blocked. `install` wraps every stdio server in the clients' configs so it starts behind `decision-os mcp-proxy` (state in `~/.decision-os`: `policy.toml`, `audit.jsonl`, `keys/audit.key` created on first use, `locks/audit.lock`, the Python gateway's layout); `uninstall` restores the files byte for byte. `keygen` writes a random 32-byte key (never overwrites) and prints the public key for `audit verify`.

## Audit log (`dos-audit`)

An append-only log: one JCS line per entry, each entry hash-chained to the previous one
and signed with Ed25519, plus a signed head file (the anchor) that makes tail truncation
detectable. `FileSink` implements `dos_core::store::AuditSink`; appends are locked across
processes and fsynced, and a damaged tail refuses further appends.

```text
dos-audit verify <log> --key <ed25519-public-key-hex> [--anchor-file <log>.anchor] [--python-compat]
```

Exit 0 verifies, 1 does not (reason on stderr), 2 is a usage error. `--python-compat`
verifies logs written by the Python oracle. A mixed Rust and Python deployment must
share one lock file (`FileSink::with_lock_path`). `FileSink` refuses to continue a log that does not match its anchor (truncated, wiped, replaced) and rolls back an entry whose anchor write fails; `adopt_unanchored(true)` lets the first append continue an oracle log. `dos-audit verify` uses `<log>.anchor` automatically (`--no-anchor` opts out). Design: `design/audit.md`; status and
open decisions: `status/audit.md`; red-team results: `findings/audit.md`.

The oracles are imported with their full history and are not edited. Each one's CI
runs unchanged from its directory (`.github/workflows/oracle-*.yml`), and the AE
conformance suite runs against every implementation (`ae-conformance.yml`).

## License

Apache-2.0 (see each oracle's `LICENSE` for the imported code).
