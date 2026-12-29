#!/usr/bin/env python3
"""Summarise perf-baseline results (stdlib only).

usage: summarize.py RUN_DIR [RUN_DIR...]
Each RUN_DIR holds results.jsonl (one JSON object per line, written by perf/stats.rs and
the workflow) and env.json. Prints Markdown: environment per run, then one table of the
latency series with p50/p95/p99 per run and the spread of p50 across runs
(max-min)/median, then sizes and memory.
"""
import json
import pathlib
import statistics
import sys


def load(d):
    d = pathlib.Path(d)
    rows = []
    for line in (d / "results.jsonl").read_text().splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    env = json.loads((d / "env.json").read_text()) if (d / "env.json").exists() else {}
    return env, rows


def fmt_ns(x):
    if x is None:
        return "-"
    if x >= 1e6:
        return f"{x / 1e6:.3f} ms"
    if x >= 1e3:
        return f"{x / 1e3:.2f} µs"
    return f"{x:.0f} ns"


def main(dirs):
    runs = [load(d) for d in dirs]
    out = []
    out.append("## Environment\n")
    out.append("| run | sha | cpu | cores | kernel | rustc | gh run/attempt |")
    out.append("|---|---|---|---|---|---|---|")
    for i, (env, _) in enumerate(runs, 1):
        out.append(
            f"| {i} | {env.get('sha', '?')[:12]} | {env.get('cpu', '?')} | {env.get('nproc', '?')} "
            f"| {env.get('kernel', '?')} | {env.get('rustc', '?')} | {env.get('run_id', '?')}/{env.get('run_attempt', '?')} |"
        )
    series = {}
    other = {}
    for i, (_, rows) in enumerate(runs):
        for r in rows:
            key = (r.get("group", "?"), r.get("name", "?"))
            if "p50" in r:
                series.setdefault(key, [None] * len(runs))[i] = r
            else:
                other.setdefault(key, [None] * len(runs))[i] = r
    out.append("\n## Latency (per operation)\n")
    hdr = "| group | name | n | " + " | ".join(
        f"r{i} p50 | r{i} p95 | r{i} p99" for i in range(1, len(runs) + 1)
    ) + " | p50 spread | ops/s (r1 mean) |"
    out.append(hdr)
    out.append("|" + "---|" * (3 + 3 * len(runs) + 2))
    for key in sorted(series):
        rs = series[key]
        cells = []
        p50s = []
        for r in rs:
            if r is None:
                cells += ["-", "-", "-"]
            else:
                cells += [fmt_ns(r["p50"]), fmt_ns(r["p95"]), fmt_ns(r["p99"])]
                p50s.append(r["p50"])
        spread = "-"
        if len(p50s) > 1 and statistics.median(p50s) > 0:
            spread = f"{(max(p50s) - min(p50s)) / statistics.median(p50s) * 100:.1f}%"
        first = next((r for r in rs if r), {})
        out.append(
            f"| {key[0]} | {key[1]} | {first.get('n', '-')} | " + " | ".join(cells)
            + f" | {spread} | {first.get('ops_per_sec', 0):,.0f} |"
        )
    # memory / extra fields of e2e rows
    out.append("\n## Gateway memory and CPU (steady-state series)\n")
    out.append("| name | " + " | ".join(f"r{i} VmHWM kB | r{i} cpu ticks" for i in range(1, len(runs) + 1)) + " | audit lines (r1) |")
    out.append("|" + "---|" * (2 + 2 * len(runs)))
    for key in sorted(k for k in series if k[0] == "e2e"):
        rs = series[key]
        cells = []
        for r in rs:
            cells += ["-", "-"] if r is None else [str(r.get("gateway_vmhwm_kb", "-")), str(r.get("gateway_cpu_ticks_measured", "-"))]
        first = next((r for r in rs if r), {})
        out.append(f"| {key[1]} | " + " | ".join(cells) + f" | {first.get('audit_lines', '-')} |")
    out.append("\n## Other measurements\n")
    out.append("| group | name | " + " | ".join(f"r{i}" for i in range(1, len(runs) + 1)) + " |")
    out.append("|" + "---|" * (2 + len(runs)))
    for key in sorted(other):
        cells = []
        for r in other[key]:
            if r is None:
                cells.append("-")
            else:
                cells.append(", ".join(f"{k}={v}" for k, v in r.items() if k not in ("group", "name")))
        out.append(f"| {key[0]} | {key[1]} | " + " | ".join(cells) + " |")
    print("\n".join(out))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
