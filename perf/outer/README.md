# perf/outer: old and new builds of the outer layers, interleaved

`bench.rs` (standard library only, built with `rustc`) is its own fake model API, client and stub
MCP server. It starts one gateway per build and sends one request to each in turn, rotating the
order, so both builds see the same machine at the same moment. `direct` is the fake API or stub
without a gateway. Every reply is compared byte by byte with what was sent.

- `ttfb_us`: request start (before connect) to the first byte of the reply body.
- `lag_us`: one text event written by the API to that event complete at the client (paced series).
- `cpu_us_per_req`: user + system time of the gateway process over the series (10 ms ticks).
- `vmhwm_kb`: peak resident memory of the gateway process in that series.

Runs only in GitHub Actions: `.github/workflows/perf-outer.yml`. `old` is the merge base with
`rust/integrate`, `new` is the pushed commit. If both have the same product code the difference
is the noise of the method.
