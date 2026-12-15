# Status: effect broker (`task/broker`)

Branch `task/broker`, base `rust/integrate` 7c82417. Design: `design/broker.md` (updated
for what was built). New crate `crates/dos-broker`; `dos-core` gains `Domain::Connector`.

## What changed

- `dos-core/src/sign.rs`: new signing domain `connector` (tag `decision-os/v1/connector`),
  with a unit test that no signature crosses between it and any other domain. Escalated as
  E17 (part 1) because the domain set is part of U-SIG.
- `dos-broker`:
  - `manifest.rs`: `verify_manifest` / `seal_manifest`. Envelope `{manifest, kid, sig}`,
    strict JSON (`parse_strict`), strict Ed25519 over JCS in the `connector` domain, closed
    field sets everywhere, effect/grant/resource-type fit, exact HTTP hosts only.
  - `path.rs`: lexical allow-shape for path arguments (relative, `/` only, plain names; no
    `..`/`.`/empty components, no `\`, `:`, `<>"|?*`, controls, lookalikes, invisible
    characters, device names incl. superscripts and `CON .txt`, leading `~`, leading space,
    trailing dot or space, length limits). Defence in depth only.
  - `fs.rs`: one `cap_std::fs::Dir` (cap-std =4.0.3) opened on the root; read (bounded),
    list, atomic write (temp in the same dir, `sync_all`, rename; a link name is replaced,
    not followed), delete (file or link, never a directory). Errors carry only the
    `io::ErrorKind`, never paths outside the root.
  - `http.rs`: own minimal HTTP/1.1 client over `std::net` (no new dependency). `http://`
    only, exact `host:port` origin match, canonical IPv4 or DNS name only, every resolved
    address class-checked (loopback/private/link-local only if granted; CGNAT, reserved,
    documentation, benchmarking, multicast, unspecified always refused; IPv4-mapped, NAT64,
    6to4 judged by the embedded IPv4), connection pinned to the checked addresses, no
    redirects, no proxies, request/response size and total-time limits, `Transfer-Encoding`
    and malformed heads refuse.
  - `lib.rs`: `Broker::execute(&Pep, &Request)` runs the effect inside
    `dos_pep::Pep::execute`; `Broker::perform(Permit)` re-derives the operation from the
    permit's signed tool and bound payload. `Broker::plan` checks without running.
- Parked, not in this PR: the `dos-exec` proxy seam the previous implementer started
  (`EffectBroker`, `record_effect`, `Proxy::with_broker`). The proxy releases on a proxy
  `Allow` without a signed one-time token, so wiring the broker there would contradict the
  task's rule. Pushed as branch `task/broker-seam-wip` (commit on top of 7c82417).

## Tests (all new files; fixtures built from `std::env::temp_dir()` at run time)

- `tests/manifest.rs` (6): signature, domain, kid, edit-after-sign, duplicate keys, BOM,
  every malformed field. Previous WIP file, never committed; one block changed from
  "wildcard accepted" to "wildcard refused" (exact origins, task scope) plus an upper-case
  host check, and `clippy::type_complexity` allowed.
- `tests/fs_adversarial.rs` (9): every lexical escape for all four operations, including
  absolute paths to the real outside sentinel in every spelling (`C:\…`, forward slashes,
  `\\?\`, `//?/`, `\\.\`, `\\localhost\C$\…`, `\\127.0.0.1\C$\…`, `C:rel`, upper/lower case),
  `..`, `a/../../b`, UNC, ADS, devices, lookalikes; case variants inside the root; Windows
  junction pointing outside (last and middle component, read/list/write/overwrite/delete);
  junction chain; unix symlinks (`#[cfg(unix)]`); Windows symlinks when the account can
  create them; size limits; directory/file shape errors; missing root.
- `tests/fs_props.rs` (1, 512 cases): generated paths from separators, dots, drives,
  devices, lookalikes, a junction/symlink to outside and the absolute outside/root paths;
  the sentinel is never read, listed, changed, and nothing is created outside.
- `tests/http.rs` (8): local `TcpListener` server; GET/POST to the granted origin; 41 URL
  shapes refused before any connection (server hit count stays 0); loopback refused unless
  granted; redirect returned as data and not followed; response size, read-to-close size,
  request size, slow server; malformed responses; injected resolver: 28 address sets refused
  incl. rebinding to loopback/metadata and mixed public+private; pinning to the checked
  address with resolution done once.
- `tests/token.rs` (4): replay refused (`AlreadySpent`) and effect ran once; decision bound
  to exact arguments and tool (`BindingMismatch`, token not spent by mismatches); untrusted
  key, DENY, forged token, bad signature, audit down: nothing deleted; a broker refusal is
  an audited `error` outcome and spends the token.
- Unit tests in `src/` (3): host validity, address classes, lexical paths.

Tests first: before `src/` existed, `cargo test -p dos-broker --no-run` failed with
`unresolved imports dos_broker::Broker, BrokerError, Output` and `cannot find function
seal_manifest`.

Run on Windows 10 (x86_64-pc-windows-gnu, 1.96.0), before the gate:

```
fs_adversarial: test result: ok. 9 passed; 0 failed
  SKIP: this account cannot create symlinks (no SeCreateSymbolicLinkPrivilege)
  test windows_symlinks_pointing_outside_refuse_when_they_can_be_made ... ok
  test junction_pointing_outside_refuses ... ok
  test junction_inside_the_root_never_reaches_outside ... ok
  test lexical_escapes_refuse_for_every_operation ... ok
fs_props:  test result: ok. 1 passed; 0 failed
http:      test result: ok. 8 passed; 0 failed
manifest:  test result: ok. 6 passed; 0 failed
token:     test result: ok. 4 passed; 0 failed
dos-core unit: test result: ok. 42 passed (incl. sign::tests::connector_domain_has_its_own_tag_and_never_crosses)
```

## Gate

```
PS> $env:CARGO_TARGET_DIR = "D:\dos-target-shared\broker"
PS> powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\.claude\hooks\dos-gate.ps1 -RepoPath C:\Users\admin\dos-wt\broker; "EXIT=$LASTEXITCODE"
EXIT=0
```

The gate prints nothing on success. It ran fmt --check, clippy -D warnings and cargo test
for `dos-broker` and `dos-core` (the changed crates). Earlier runs failed for reasons
outside this change, each fixed by the coordinator in the gate or the machine and not by
changing code: an unknown clippy lint in the gate (E0602), `$ErrorActionPreference = "Stop"`
turning cargo's stderr progress into a fatal error, disk full on D: (os error 112), and a
missing test binary after that disk cleanup. The run just before the last one showed every
`dos-broker` suite and every `dos-core` suite up to `redteam_sign_randfuzz` passing
(3, 9, 1, 8, 6, 4, 42, 39, 1, 1, 18, 1).

## Not done

- Not run on Linux or macOS here: the `#[cfg(unix)]` symlink tests and the unix branch of
  `fs_props` have not been executed. Windows symlink test skipped (no privilege); junctions
  did run.
- No red-team or verifier round yet (CLAUDE.md steps 3 to 5).
- No gateway wiring (design 3.3, parked branch) and no `dos-gateway` e2e test.
- The PEP audit records the effect outcome as `ok`/`error`; the broker's refusal code,
  effect kind and resource id are not in the audit entry yet (`Broker::plan` exists so a
  caller can audit them before asking for a decision).
- `https` (E17 part 2).

## Open risks

- Hard links: a hard link that already exists inside the root to a file outside is a file
  inside the root to cap-std. Only the owner can create it, but the grant then reaches it.
- Windows case-insensitivity and 8.3 short names alias names inside the root (never
  outside); resource ids are not canonical across such aliases, which matters once policy
  keys on them.
- The HTTP client is minimal by design (no chunked bodies, no keep-alive); servers that
  only answer chunked are refused, not mis-parsed.
- A broker refusal inside the PEP closure spends the token (fail closed, but the agent
  needs a new decision); `Broker::plan` lets callers catch most of these before asking.

## Review round 1 (PR #18): RT-B1 and two hardening items

Red-team repro copied as a new file `tests/redteam_broker_links.rs` from
`origin/review/rt-broker`. The only change is adding `clippy::collapsible_if` to its allow list,
so it passes the gate's `-D warnings`; no assertion was touched. Before the fix:

```
test hard_link_to_outside_file_must_not_leak_content ... FAILED
test junction_swap_race_never_reads_outside ... ok
thread 'hard_link_to_outside_file_must_not_leak_content' panicked at crates\dos-broker\tests\redteam_broker_links.rs:36:5:
outside file content was read through a hard link: Ok(Read([111, 117, 116, 115, 105, 100, 101, 45, 116, 104, 101, 45, 114, 111, 111, 116]))
test result: FAILED. 1 passed; 1 failed
```

Fixes:
- RT-B1 (S3): `fs.rs` reads the link count from the open handle (unix `nlink`; Windows
  `number_of_links` through cap-primitives `_WindowsByHandle`, filled by
  `GetFileInformationByHandle`; new Windows-only dependency `cap-primitives =4.0.3`, already
  in the tree). A regular file with a count other than 1, or an unknown count, is refused with
  `hard_link` for read and for overwrite. Delete still removes only the inside name.
- DNS: `http.rs` runs the resolver on its own thread and waits with `recv_timeout` until the
  request deadline (`timeout_ms`), then refuses with `http`.
- Listing: names that are not UTF-8 are left out and counted, as the new variant
  `Output::PartialListing { names, skipped }`; the listing no longer fails.

New tests in `tests/broker_hardening.rs`: hard link to outside (read and overwrite refused,
outside sentinel intact, delete removes only the inside name), inside twin links refused, a
hanging resolver refused in under 2 s with no connection made, a lone-surrogate name skipped
and counted. After the fix (Windows, `cargo test -p dos-broker -- --nocapture`):

```
broker_hardening:     test result: ok. 3 passed; 0 failed
fs_adversarial:       test result: ok. 9 passed; 0 failed   (SKIP: no symlink privilege, as before)
fs_props:             test result: ok. 1 passed; 0 failed
http:                 test result: ok. 8 passed; 0 failed
manifest:             test result: ok. 6 passed; 0 failed
redteam_broker_links: test result: ok. 2 passed; 0 failed
token:                test result: ok. 4 passed; 0 failed
unit:                 test result: ok. 3 passed; 0 failed
```

Still open: an inside file that has a legitimate second name is now unreadable through the
broker (fail closed by design). The unix `nlink` path has not run here (Linux CI).

## Review round 2 (RT2)

Red-team round 2 tests: `tests/redteam_broker2_http.rs` (slowloris against the deadline, a
bare-LF head smuggling chunked framing, hanging resolutions) and `tests/broker_hardening2.rs`.
Without the fix in `http.rs` (stashed), Windows:

```
test heads_that_could_hide_a_header_refuse ... FAILED
test resolver_threads_are_capped_and_freed_when_they_end ... FAILED
test result: FAILED. 0 passed; 2 failed
```

Fixes in `http.rs`:
- RT2-1 (resolver threads): at most 16 resolver threads in the process; a lookup abandoned at
  its deadline keeps its slot until its thread ends (a drop guard gives it back, also on
  panic). At the cap a call refuses at once with `http`.
- RT2-2 (response head): every head line must be visible ASCII, space or tab; a bare CR or
  LF, controls, DEL, non-ASCII and obs-fold continuation lines refuse; header names must be
  RFC 9110 tokens (so `Transfer-Encoding : chunked` and an empty name refuse).
- Slowloris: already bounded by the request deadline; the test stays as a permanent repro.

After the fix (`cargo test -p dos-broker`, Windows gnu 1.96.0): every binary `ok`, including
`broker_hardening2: 2 passed`, `redteam_broker2_http: 3 passed`. `cargo clippy -p dos-broker
--all-targets -- -D warnings` and `cargo fmt --check` clean.

CI `test (windows-latest)` failed on 2026-12-06 in `dos-audit` `killnine` round 0, not in
this crate. Cause: a kill that lands after the first entry is written but before the first
anchor publish leaves a non-empty log with no anchor, which `FileSink` refuses (by design,
`adopt_unanchored` off). Slow runner disks make round 0 hit that window; the same test passes
on later runs of the same base. The fix (write-ahead `<log>.pending`, anchor reconciliation)
belongs to `task/e10-audit`, not to this branch.
