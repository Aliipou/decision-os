# Status: os-boundary (Q1, theory gap B5)

Branch `task/os-boundary` off `origin/rust/integrate` 4b6f03a. Design: `design/os-boundary.md`.

## Done (Windows, run locally)
- New crate `dos-osboundary`: restricted Low-IL token spawn, mandatory labels, overlap check;
  Linux `run_as` uid/gid or landlock; reuses `windows-sys 0.61.2` from Cargo.lock.
- Wired: `Proxy::with_boundary`, `GatewaySettings.boundary`, `home_boundary`,
  `decision-os mcp-proxy [--writable <dir>]`.
- Tests: `dos-osboundary/tests/boundary.rs` (5), `dos-exec/tests/os_boundary.rs` (2).
- Mutants M1-M3 killed (see design doc).

## Not done / open
- Linux landlock path not compiled locally (no Linux target installed); CI is the signal.
- `docs/SELF-PROTECTION.md` is not on `rust/integrate` (it lives on PR #16); its "What this
  is not" pointer to `design/os-boundary.md` must be added when #16 and this branch meet.
- Read confidentiality of the audit key (Low IL can read it) is open.
- `decision-os proxy` (explicit flags) keeps the boundary off.
