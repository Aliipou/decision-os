# dos-ui: the local dashboard

## Goal

`decision-os ui [--home H] [--port N]` serves the oracle's dashboard (`gateway/ui.py` +
`dashboard.html`) from the Rust binary: list pending approvals, approve or deny one (once or
"always"), show whether the audit chain verifies. The dashboard holds no signing authority:
approving only flips the file-backed approval record (`<home>/approvals/<id>.json`) that the
proxy is waiting on, and the proxy still decides, audits and forwards. Same token and Host
checks as the oracle, plus an Origin check on POST.

Out of scope (oracle has them, later task): mode toggle (`/api/mode`), coverage, forget a
learned choice, activity table from the audit tail, opening a browser.

## Two approaches

1. **Hand-written HTTP/1.1 on `std::net`** (one request per connection, `Connection: close`,
   thread per connection with a cap). No new dependency, every limit explicit and testable,
   small attack surface (we parse only what we need and refuse the rest).
2. **A framework (axum/hyper or tiny_http).** Robust parser, but a new dependency tree for a
   loopback page with four routes, and the offline registry rule forbids new deps.

**Choice: 1.** The parser is strict: anything unusual is refused rather than interpreted.

## Shared code without a cycle

The approval and learned-choice file formats and the home layout move from `dos-cli` into
`dos-ui` (`dos_ui::store`, `dos_ui::home`). `dos-cli` depends on `dos-ui`; `dos-ui` does not
depend on `dos-cli` or `dos-exec`. The `FileApprovals` implementation of the `dos_exec`
`Approvals` trait stays in `dos-cli` and calls the shared functions, so both write and read
the very same records.

## Failure modes (each must refuse)

| Input | Result |
|---|---|
| Missing or wrong token (`X-DOS-Token` header or `t=` query), on `/` or any `/api/*` | 403, compared in constant time |
| Host not exactly `127.0.0.1:<port>` or `localhost:<port>` (case-insensitive), missing, or repeated | 403 (DNS rebinding) |
| `Origin` present and not `http://127.0.0.1:<port>` / `http://localhost:<port>` (incl. `null`), any method | 403 |
| `Sec-Fetch-Site` present and not `same-origin`/`none` on POST | 403 |
| Request head over 8 KiB, more than 64 headers, line without CRLF structure | 431 / 400 |
| `Content-Length` over 4 KiB, invalid, repeated; any `Transfer-Encoding` | 413 / 400 / 501 |
| Whole request not received within the deadline (slowloris), default 5 s | 408, connection closed |
| Too many concurrent connections (32) | connection closed at once |
| Method other than GET/POST, non-`HTTP/1.x`, target not starting with `/` | 405 / 505 / 400 |
| Path with `%`, `..`, `\`, `//` or any char outside `[A-Za-z0-9/_.-]`; approval id failing `valid_id` | 404 / 400, no file touched |
| Unknown path, directory-like paths | 404 (there are no files served from disk: no listing) |
| Approve/deny an id that is not a pending record (missing, already resolved, garbage JSON) | 404 |
| Body that is not a JSON object, `always` not a boolean | 400 |
| Audit log present but key unreadable, chain broken, anchor missing/mismatched, log missing while an anchor exists | status `ok: false` with the verifier's code |

The server binds `127.0.0.1` only (never `0.0.0.0`); the token is 32 bytes from `getrandom`
per run, printed only in the URL on stdout. The page reads the token from its own URL and
drops it from the address bar (`history.replaceState`); it is never templated into HTML.
Responses carry the oracle's CSP, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
`Cache-Control: no-store`, plus `X-Content-Type-Options: nosniff`.

## Test plan

`crates/dos-ui/tests/server.rs` (raw `TcpStream`, server on port 0 in-process):
wrong/missing token on `/` and API; token via header and via query; wrong Host
(`evil.com:<port>`, other port, missing, duplicated); wrong Origin and `null` on POST;
oversize head, oversize Content-Length, chunked; slow request gets 408 within the deadline;
approve/deny flip a pending record written by the shared writer, `always` records the learned
choice; traversal ids (`..`, `%2e%2e`, `a\b`, encoded slash, long id) refused and no file
outside `approvals/` changes; audit status ok on a real `FileSink` log, not ok after
tampering. `dos-cli` e2e: the real binary `decision-os ui --port 0` prints the URL; an
`mcp-proxy` Ask is listed by `GET /api/approvals` and approved over HTTP, the call runs.
Unit tests: constant-time compare, Host/Origin matching, path validation.
