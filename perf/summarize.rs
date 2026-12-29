//! Summarise perf-baseline results. Standalone, no dependencies:
//!   rustc --edition 2021 -O perf/summarize.rs -o target/perf-summarize
//!   target/perf-summarize RUN_DIR [RUN_DIR...]
//! Each RUN_DIR holds results.jsonl (flat JSON objects, one per line, written by
//! perf/stats.rs and the workflow) and env.json (one flat JSON object). Prints Markdown:
//! environment per run, latency table with p50/p95/p99 per run and the spread of p50
//! across runs ((max-min)/median), gateway memory/CPU, and the remaining measurements.

use std::collections::BTreeMap;
use std::fmt::Write as _;

#[derive(Clone, Debug)]
enum V {
    S(String),
    N(f64),
    Raw(String),
}

impl V {
    fn text(&self) -> String {
        match self {
            V::S(s) | V::Raw(s) => s.clone(),
            V::N(n) => {
                if n.fract() == 0.0 && n.abs() < 1e15 {
                    format!("{}", *n as i64)
                } else {
                    format!("{n}")
                }
            }
        }
    }
    fn num(&self) -> Option<f64> {
        match self {
            V::N(n) => Some(*n),
            _ => None,
        }
    }
}

type Obj = Vec<(String, V)>;

/// Parses one flat JSON object (string, number, true/false/null values; no nesting).
fn parse(line: &str) -> Option<Obj> {
    let b: Vec<char> = line.trim().chars().collect();
    let mut i = 0;
    let ws = |i: &mut usize| {
        while *i < b.len() && b[*i].is_whitespace() {
            *i += 1;
        }
    };
    let string = |i: &mut usize| -> Option<String> {
        if b.get(*i) != Some(&'"') {
            return None;
        }
        *i += 1;
        let mut s = String::new();
        while *i < b.len() {
            let c = b[*i];
            *i += 1;
            match c {
                '"' => return Some(s),
                '\\' => {
                    let e = *b.get(*i)?;
                    *i += 1;
                    match e {
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        'r' => {}
                        'u' => {
                            let h: String = b.get(*i..*i + 4)?.iter().collect();
                            *i += 4;
                            s.push(char::from_u32(u32::from_str_radix(&h, 16).ok()?).unwrap_or('?'));
                        }
                        other => s.push(other),
                    }
                }
                c => s.push(c),
            }
        }
        None
    };
    ws(&mut i);
    if b.get(i) != Some(&'{') {
        return None;
    }
    i += 1;
    let mut out = Vec::new();
    loop {
        ws(&mut i);
        if b.get(i) == Some(&'}') {
            return Some(out);
        }
        let k = string(&mut i)?;
        ws(&mut i);
        if b.get(i) != Some(&':') {
            return None;
        }
        i += 1;
        ws(&mut i);
        let v = if b.get(i) == Some(&'"') {
            V::S(string(&mut i)?)
        } else {
            let st = i;
            while i < b.len() && b[i] != ',' && b[i] != '}' {
                i += 1;
            }
            let t: String = b[st..i].iter().collect::<String>().trim().to_owned();
            t.parse::<f64>().map(V::N).unwrap_or(V::Raw(t))
        };
        out.push((k, v));
        ws(&mut i);
        match b.get(i) {
            Some(',') => i += 1,
            Some('}') => return Some(out),
            _ => return None,
        }
    }
}

fn get<'a>(o: &'a Obj, k: &str) -> Option<&'a V> {
    o.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}

fn gs(o: &Obj, k: &str) -> String {
    get(o, k).map_or("?".into(), V::text)
}

fn ns(x: Option<f64>) -> String {
    match x {
        None => "-".into(),
        Some(x) if x >= 1e6 => format!("{:.3} ms", x / 1e6),
        Some(x) if x >= 1e3 => format!("{:.2} µs", x / 1e3),
        Some(x) => format!("{x:.0} ns"),
    }
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = v.len();
    if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 }
}

fn main() {
    let dirs: Vec<String> = std::env::args().skip(1).collect();
    if dirs.is_empty() {
        eprintln!("usage: perf-summarize RUN_DIR [RUN_DIR...]");
        std::process::exit(2);
    }
    let nr = dirs.len();
    let mut envs = Vec::new();
    let mut series: BTreeMap<(String, String), Vec<Option<Obj>>> = BTreeMap::new();
    let mut other: BTreeMap<(String, String), Vec<Option<Obj>>> = BTreeMap::new();
    for (i, d) in dirs.iter().enumerate() {
        let env = std::fs::read_to_string(format!("{d}/env.json"))
            .ok()
            .and_then(|s| parse(&s))
            .unwrap_or_default();
        envs.push(env);
        let text = std::fs::read_to_string(format!("{d}/results.jsonl")).unwrap_or_default();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let Some(o) = parse(line) else {
                eprintln!("skipping unparsable line in {d}: {line}");
                continue;
            };
            let key = (gs(&o, "group"), gs(&o, "name"));
            let map = if get(&o, "p50").is_some() { &mut series } else { &mut other };
            map.entry(key).or_insert_with(|| vec![None; nr])[i] = Some(o);
        }
    }
    let mut out = String::new();
    let _ = writeln!(out, "## Environment\n\n| run | sha | cpu | cores | kernel | rustc | run id/attempt |\n|---|---|---|---|---|---|---|");
    for (i, e) in envs.iter().enumerate() {
        let sha = gs(e, "sha");
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {}/{} |",
            i + 1,
            &sha[..sha.len().min(12)],
            gs(e, "cpu"),
            gs(e, "nproc"),
            gs(e, "kernel"),
            gs(e, "rustc"),
            gs(e, "run_id"),
            gs(e, "run_attempt")
        );
    }
    let _ = write!(out, "\n## Latency (per operation)\n\n| group | name | n |");
    for i in 1..=nr {
        let _ = write!(out, " r{i} p50 | r{i} p95 | r{i} p99 |");
    }
    let _ = writeln!(out, " p50 spread | ops/s (first run, from mean) |");
    let _ = writeln!(out, "|{}", "---|".repeat(3 + 3 * nr + 2));
    for ((g, n), rs) in &series {
        let first = rs.iter().flatten().next();
        let _ = write!(out, "| {g} | {n} | {} |", first.map_or("-".into(), |o| gs(o, "n")));
        let mut p50s = Vec::new();
        for r in rs {
            match r {
                None => out.push_str(" - | - | - |"),
                Some(o) => {
                    let f = |k| get(o, k).and_then(V::num);
                    if let Some(p) = f("p50") {
                        p50s.push(p);
                    }
                    let _ = write!(out, " {} | {} | {} |", ns(f("p50")), ns(f("p95")), ns(f("p99")));
                }
            }
        }
        let spread = if p50s.len() > 1 {
            let (mx, mn) = p50s.iter().fold((f64::MIN, f64::MAX), |(a, b), &x| (a.max(x), b.min(x)));
            let m = median(&mut p50s);
            if m > 0.0 { format!("{:.1}%", (mx - mn) / m * 100.0) } else { "-".into() }
        } else {
            "-".into()
        };
        let ops = first.and_then(|o| get(o, "ops_per_sec")).and_then(V::num).unwrap_or(0.0);
        let _ = writeln!(out, " {spread} | {ops:.0} |");
    }
    let _ = write!(out, "\n## Gateway memory and CPU (steady-state e2e series)\n\n| name |");
    for i in 1..=nr {
        let _ = write!(out, " r{i} VmHWM kB | r{i} CPU ticks (10 ms) |");
    }
    let _ = writeln!(out, " audit lines (first run) |\n|{}", "---|".repeat(2 + 2 * nr));
    for ((g, n), rs) in series.iter().filter(|(k, _)| k.0.as_str() == "e2e") {
        let _ = g;
        let _ = write!(out, "| {n} |");
        for r in rs {
            match r {
                None => out.push_str(" - | - |"),
                Some(o) => {
                    let _ = write!(out, " {} | {} |", gs(o, "gateway_vmhwm_kb"), gs(o, "gateway_cpu_ticks_measured"));
                }
            }
        }
        let first = rs.iter().flatten().next();
        let _ = writeln!(out, " {} |", first.map_or("-".into(), |o| gs(o, "audit_lines")));
    }
    // Pipelined series: calls per second per run.
    let _ = write!(out, "\n## Throughput (calls/s, pipelined load)\n\n| name |");
    for i in 1..=nr {
        let _ = write!(out, " r{i} |");
    }
    let _ = writeln!(out, " spread |\n|{}", "---|".repeat(2 + nr));
    for ((_, n), rs) in series
        .iter()
        .filter(|(_, rs)| rs.iter().flatten().any(|o| get(o, "throughput_per_s").is_some()))
    {
        let _ = write!(out, "| {n} |");
        let mut v = Vec::new();
        for r in rs {
            match r.as_ref().and_then(|o| get(o, "throughput_per_s")).and_then(V::num) {
                Some(t) => {
                    v.push(t);
                    let _ = write!(out, " {t:.0} |");
                }
                None => out.push_str(" - |"),
            }
        }
        let spread = if v.len() > 1 {
            let (mx, mn) = v.iter().fold((f64::MIN, f64::MAX), |(a, b), &x| (a.max(x), b.min(x)));
            let m = median(&mut v);
            if m > 0.0 { format!("{:.1}%", (mx - mn) / m * 100.0) } else { "-".into() }
        } else {
            "-".into()
        };
        let _ = writeln!(out, " {spread} |");
    }
    let _ = writeln!(
        out,
        "\n## Choices: allocations and sizes (first run that has the row)\n\n| name | allocs/op | alloc bytes/op | size |\n|---|---|---|---|"
    );
    for ((_, n), rs) in series.iter().filter(|(k, _)| k.0.as_str() == "choice") {
        let Some(o) = rs.iter().flatten().next() else { continue };
        let size: Vec<String> = ["out_bytes", "in_bytes", "disk_bytes_per_op", "msg_bytes", "batch_size", "cpu_sha_ni"]
            .iter()
            .filter_map(|k| get(o, k).map(|v| format!("{k}={}", v.text())))
            .collect();
        let _ = writeln!(
            out,
            "| {n} | {} | {} | {} |",
            get(o, "allocs_per_op").map_or("-".into(), V::text),
            get(o, "alloc_bytes_per_op").map_or("-".into(), V::text),
            size.join(", ")
        );
    }
    let _ = write!(out, "\n## Other measurements\n\n| group | name |");
    for i in 1..=nr {
        let _ = write!(out, " r{i} |");
    }
    let _ = writeln!(out, "\n|{}", "---|".repeat(2 + nr));
    for ((g, n), rs) in &other {
        let _ = write!(out, "| {g} | {n} |");
        for r in rs {
            match r {
                None => out.push_str(" - |"),
                Some(o) => {
                    let cells: Vec<String> = o
                        .iter()
                        .filter(|(k, _)| k != "group" && k != "name")
                        .map(|(k, v)| format!("{k}={}", v.text()))
                        .collect();
                    let _ = write!(out, " {} |", cells.join(", "));
                }
            }
        }
        out.push('\n');
    }
    print!("{out}");
}
