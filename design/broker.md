# Design: the effect broker (`dos-broker`)

Status: provisional direction accepted by the owner ("effect broker instead of forwarding
proxy"). Branch `task/broker`, base `rust/integrate` at 7c82417. Sources: theory-gap E3, F6,
Q2, B3, B4 (`origin/design/theory-gap`), `design/trusted-path.md` (`origin/design/trusted-path`).

## 1. Goal

Today a permitted `tools/call` is forwarded to an MCP server whose real effect is unknown,
and the policy judges path arguments as text. `projects/link/../x` is judged as `projects/x`
while the filesystem resolves it through `link`, which can point anywhere (E3). The gate
reasons about tool names, not about whose resource is touched (Q2).

The broker removes that class for the tools it knows:

1. A **signed connector manifest** (owner key, signing domain `connector`) declares, per
   tool, the effect kind (`fs.read`, `fs.write`, `fs.delete`, `http.get`, `http.post`), the
   resource type, which argument the resource id is derived from, and the owner. It also
   carries the grant: the filesystem root, or the HTTP hosts and ports.
2. A tool with a manifest is **executed by the gateway itself** through a typed connector,
   after the existing decision. It is never forwarded.
3. A tool without a manifest has an `unknown_effect`. It DEFERs (CEE B7: uncertain state, no
   new privileged effect): `Connectors::execute` meets the call with a live DEFER through the
   PEP evaluator seam, so the PEP refuses it (`verdict_defer`), audits the refusal, and the
   one-time token stays unspent. It is never forwarded. A legacy forward, if ever kept, needs
   an explicit, audited owner override (`design/cee/design.md` 2.1).
4. Every brokered call is audited with its effect and its resource ids before the effect.

Out of scope: sandboxing the upstream MCP servers (B5), per-task capabilities minted by the
kernel (B4 beyond the static grant), the PEP wiring of `design/trusted-path.md`, TLS for the
HTTP connector (licence question, see section 6), payment and messaging connectors.

## 2. Two approaches

**A. Validate, then forward.** Keep forwarding, but resolve paths with `canonicalize` and
check the result against the root before forwarding. Rejected: a check on a path followed
by someone else's open is a time-of-check to time-of-use race (the link can be swapped
between the check and the server's open), and the server can still do anything else. It
keeps the gate judging strings for an effect it does not perform.

**B. Perform the effect (chosen).** The gateway opens a capability directory once (cap-std
`Dir`) and does every filesystem operation through it, so resolution is beneath the root by
construction, including symlinks, junctions and `..`, at the moment of the operation. HTTP
requests are made by the gateway to addresses it resolved and checked itself. The MCP server
never sees the call. This is the reference-monitor shape of B3, and the same split as the
"Sovereign Execution Broker" paper (arXiv 2606.20520): a broker that holds the authority and
an untrusted planner that only proposes typed effects. Difference: our grants are signed by
the owner per connector and audited in the signed chain; the paper's broker policy is local
configuration.

Defence in depth inside B: the argument is also checked lexically (no `..`, no absolute,
drive, UNC or device paths, no stream names, no separator or dot lookalikes) before cap-std
sees it. The lexical check alone is not trusted; cap-std is the boundary.

## 3. Shapes

### 3.1 Manifest

File: `<home>/connectors/<name>.json`, an envelope
`{"manifest": {...}, "kid": "<hex>", "sig": "<hex>"}`. The signature is Ed25519 over
`"decision-os/v1/connector" 0x00 JCS(manifest)` (new `Domain::Connector`), checked with
`verify_strict` against the owner key (`<home>/keys/owner.pub`, 64 hex). The envelope is
parsed with `dos_core::canon::parse_strict` (duplicate keys, BOM, lone surrogates refused).

```json
{"v": 1, "connector": "files", "server": "files", "owner": "ali",
 "grant": {"kind": "fs", "root": "/home/ali/projects", "max_bytes": 1048576},
 "tools": {
   "read_file":  {"effect": "fs.read",   "resource_type": "file",      "resource_arg": "path", "owner": "ali"},
   "list_dir":   {"effect": "fs.read",   "resource_type": "directory", "resource_arg": "path", "owner": "ali"},
   "write_file": {"effect": "fs.write",  "resource_type": "file",      "resource_arg": "path", "content_arg": "content", "owner": "ali"},
   "delete_file":{"effect": "fs.delete", "resource_type": "file",      "resource_arg": "path", "owner": "ali"}}}
```

HTTP grant: `{"kind": "http", "hosts": [{"host": "api.example.com", "port": 80}],
"allow_loopback": false, "allow_private": false, "allow_link_local": false,
"max_request_bytes": n, "max_response_bytes": n, "timeout_ms": n}`; tools use
`http.get` / `http.post`, `resource_type` `url`, `resource_arg` names the URL argument,
`body_arg` the POST body. Every host is an exact origin: a lower-case DNS name or a canonical
dotted-quad IPv4 literal, matched with its port. No wildcard of any shape (owner scope,
2026-12-05: "an allowlist of exact origins"); upper-case is lowered when the manifest is read.

Every unknown key, missing key, wrong type, unknown effect, effect that does not fit the
grant kind (`http.get` under an `fs` grant), `v` other than 1, empty tool table, or
`resource_type` other than `file`/`directory` (fs) or `url` (http) refuses the whole manifest.

Resource ids: `fs:<connector>:<relative path with />` and `http:<connector>:<url>`.

### 3.2 Every effect goes through the PEP (as built in this PR)

`Broker::execute(&Pep, &Request)` calls `dos_pep::Pep::execute` and performs the effect inside
its closure. So an effect runs only with a decision signed by a trusted key, bound by the
action fingerprint to the exact tool and arguments, permitting, unexpired, unrevoked, with
its one-time token spent now for the first time and the intent audit entry durable first.
`Broker::perform` takes a `dos_pep::Permit`, which only the PEP can construct, and re-derives
the operation from the permit's signed tool and bound payload (never from the raw request).
A broker refusal inside the closure (bad path, outside the grant) is an `error` outcome in
the PEP audit and the token is spent. `Broker::plan` gives the effect and resource id without
running anything, for a caller that wants to show or audit it before asking for a decision.

### 3.3 Proxy seam (NOT in this PR)

The seam below was prototyped and is parked on branch `task/broker-seam-wip`: the forwarding
proxy reaches `release` on a proxy `Allow` without a signed one-time decision, so wiring the
broker there would run effects without a token. It lands with the trusted-path PEP wiring.

`dos-exec` gets a trait `EffectBroker { fn prepare(&CallRequest) -> Brokered }` with
`Brokered::{Unknown, Refuse(reason), Run(BrokeredCall)}` and `Proxy::with_broker`. In
`release` (only reached after `Allow`):

- `Unknown`: DEFER, audited, never forwarded (superseded the earlier "forward as today";
  CEE B7, `Connectors` / `Route` in `dos-broker` have no forward disposition).
- `Refuse`: audit `DENY` with the effect, reply `isError`.
- `Run`: audit `ALLOW` with effect and resource ids (fail closed if the write fails), run the
  connector, reply `{"result": {"content": [...], "isError": false}}`. A connector error
  after the audit writes a second entry (`DENY`, `executed: false`, `broker: <reason>`) and
  replies `isError`.

`AuditSink::record_effect` is a new provided method (default: `record`), so existing sinks
keep working; `CoreAudit` writes `effect` and `resources` into the entry.

`dos-gateway`: `GatewaySettings::broker: Option<Broker>`; `from_home` loads
`<home>/connectors/*.json` when `<home>/keys/owner.pub` exists. A manifest that does not
verify is not loaded and is reported on stderr; its tools then DEFER as `unknown_effect`,
never forwarded and never brokered unchecked. A manifest whose grant cannot be opened (root
missing) is likewise not loaded.

## 4. Failure modes (each must refuse)

Manifest: bad signature; signature under another domain (`decision`); wrong key; kid
mismatch; duplicate key in envelope or manifest; unknown field; `v` != 1; effect kind not in
the closed set; effect/grant mismatch; manifest for another server (not applied); edited
byte after signing.

Filesystem (argument level, before cap-std): empty path, NUL or control characters, `..`
anywhere, absolute `/x`, `\x`, drive `C:x` and `C:\x`, UNC `\\server\share`, `\\?\` and
`\\.\` prefixes, alternate data streams (`a:b`), Windows device names in any component with
any extension or case (`NUL`, `con.txt`, `COM1`, `LPT9`, `CONIN$`, superscript `COM¹`),
trailing dot or space, characters `<>"|?*`, separator or dot lookalikes (U+2215, U+2044,
U+FF0F, U+FF3C, U+FF0E, U+2024, U+FE52), invisible format characters (U+200B..U+200F,
U+202A..U+202E, U+2060..U+2064, U+FEFF), more than 1024 bytes or a component over 255 bytes,
non-string or missing argument.

Filesystem (cap-std level): symlink or junction inside the root pointing outside (read,
write, delete, list through it, and as an intermediate component), a link chain, a file
larger than `max_bytes`, a write payload larger than `max_bytes`, delete of a directory,
write whose parent does not exist. A write replaces atomically (temp file in the same
directory, then rename) so a reader never sees a partial file, and a write to a name that is
a link replaces the link, never its target.

Hard links (RT-B1, review of PR #18): cap-std confines path resolution, not inodes, so a hard
link inside the root can be a second name for a file outside it. After a file is opened
through the `Dir`, the link count is read from the open handle (unix `nlink`; Windows
`nNumberOfLinks` from `GetFileInformationByHandle`, through cap-primitives
`_WindowsByHandle`). A regular file with more than one name, or whose count is unknown, is
refused (`hard_link`) for read and for overwrite. Delete is allowed: it removes only the
inside name. Inside files with two inside names are refused too; the broker cannot tell
where the other name is.

Listing: a name that is not UTF-8 is left out and counted (`PartialListing { names,
skipped }`), never mangled and never fatal for the rest of the listing.

HTTP name resolution runs on its own thread under the same deadline as the request
(`timeout_ms`); the system resolver has no timeout of its own, so a lookup still running at
the deadline is abandoned and the call refuses.

HTTP: scheme other than `http` (https refused until TLS lands, section 6); userinfo in the
URL; host or port not in the grant (exact match only); IP literal not in the grant; IPv6
literals and non-canonical IPv4 forms (`127.1`, `2130706433`, `0177.0.0.1`); fragments,
backslashes, spaces, controls or non-ASCII anywhere in the URL; any resolved address loopback, private, link-local, CGNAT, unspecified, multicast,
broadcast, documentation, benchmarking or reserved, unless the grant allows that class
(only loopback, private and link-local can be allowed); IPv4-mapped, NAT64 and 6to4 IPv6
addresses are judged by their embedded IPv4; a host that resolves to no address; DNS
rebinding (the connection goes only to the addresses that were checked, never re-resolved);
a redirect (never followed; the 3xx is returned as data); a request body over
`max_request_bytes`; a response over `max_response_bytes`; a server slower than
`timeout_ms`; environment proxies (never used).

Gateway: a tool with a manifest is never forwarded, also when the broker refuses; an audit
write failure refuses before the effect; a denied call never reaches the broker.

## 5. Test plan

Tests first, see them fail, then code.

- `dos-core`: `Domain::Connector` tag, round trip, cross-domain refusal (new test).
- `dos-broker/tests/manifest.rs`: every manifest refusal above, a valid manifest, resource
  id derivation.
- `dos-broker/tests/fs_adversarial.rs`: every lexical refusal; junction escape (Windows,
  runs here); symlink escape (`#[cfg(unix)]`: this machine refuses symlink creation without
  admin, so these run on Linux CI only); atomic replace; size limits; delete and list.
- `dos-broker/tests/fs_props.rs`: proptest. Generated path arguments from an alphabet of
  separators, `.`, `..`, drive letters, device names, lookalikes and links; for every one,
  the operation either fails or touches a file whose canonical path is under the root, and a
  sentinel file outside the root is never read, written or deleted.
- `dos-broker/tests/http.rs`: local `TcpListener` test server; grant checks, private
  address classes, rebinding through an injected resolver, redirects not followed, size and
  time limits.
- `dos-broker/tests/token.rs`: one-time token (replay refused, effect once), binding to the
  exact tool and arguments, untrusted key, DENY, forged token, bad signature, audit down.
- Later (with section 3.3), `dos-gateway/tests/broker_e2e.rs`: real proxy with the fake MCP server and a signed
  manifest; brokered write lands in the root and never reaches the server; escape attempt
  refused and audited; unmanifested tool deferred and audited, never forwarded; audit log
  verifies. Throwaway HOME for everything that touches config.

## 6. Decisions recorded

- `cap-std` exact version pinned in `crates/dos-broker/Cargo.toml`, see `status/broker.md`.
- HTTP client: a minimal HTTP/1.1 client over `std::net` in `src/http.rs` (about 150 lines)
  instead of `ureq`: one request per connection (`Connection: close`), `Content-Length` or
  read-to-close bodies only (`Transfer-Encoding` refuses), no redirects, no proxies, connects
  only to the addresses it checked. No new dependency tree to audit. TLS needs `rustls` + `ring` +
  `webpki-roots`, whose licences (ISC, CDLA-Permissive-2.0) are not in `deny.toml`. That is
  a licensing question for the owner (ESCALATION E17), so `https` is refused for now.
- New signing domain `connector` (ESCALATION E17).
