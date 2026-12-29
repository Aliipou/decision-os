//! Measurement helpers shared by the `perf_*` tests (included with `#[path]`).
//! No dependencies: `std::time::Instant` and `std::hint::black_box`.
//! Every result is one JSON line printed as `PERF {...}` and appended to `$PERF_OUT`.
#![allow(dead_code)]

use std::io::Write as _;
use std::time::Instant;

pub fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Iterations per measured series (default 1000) and warm-up iterations (default 200).
pub fn iters() -> (usize, usize) {
    (env_usize("PERF_N", 1000), env_usize("PERF_WARMUP", 200))
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    // nearest-rank
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

/// Summarises `samples_ns` (one entry per operation) and records it.
pub fn report(group: &str, name: &str, samples_ns: &[f64], batch: usize, warmup: usize, extra: &str) {
    let mut s = samples_ns.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = s.len();
    let mean = s.iter().sum::<f64>() / n.max(1) as f64;
    let line = format!(
        "{{\"group\":\"{group}\",\"name\":\"{name}\",\"unit\":\"ns\",\"n\":{n},\"batch\":{batch},\"warmup\":{warmup},\"min\":{:.1},\"p50\":{:.1},\"p90\":{:.1},\"p95\":{:.1},\"p99\":{:.1},\"max\":{:.1},\"mean\":{:.1},\"ops_per_sec\":{:.1}{extra}}}",
        s.first().copied().unwrap_or(f64::NAN),
        pct(&s, 50.0),
        pct(&s, 90.0),
        pct(&s, 95.0),
        pct(&s, 99.0),
        s.last().copied().unwrap_or(f64::NAN),
        mean,
        if mean > 0.0 { 1e9 / mean } else { 0.0 },
    );
    record(&line);
}

/// Records a raw JSON object line (for sizes, RSS, environment).
pub fn record(json_line: &str) {
    println!("PERF {json_line}");
    if let Ok(p) = std::env::var("PERF_OUT") {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            let _ = writeln!(f, "{json_line}");
        }
    }
}

/// Times `n` samples after `warmup` untimed samples; each sample runs `batch` back-to-back
/// calls of `f` (per-op time = sample / batch). `f` gets the global call index, so callers
/// can use per-call inputs (one-time tokens) or close a group every `batch` calls.
/// Callers put outputs through `black_box`.
pub fn measure(batch: usize, n: usize, warmup: usize, mut f: impl FnMut(usize)) -> Vec<f64> {
    let mut idx = 0usize;
    for _ in 0..warmup * batch {
        f(idx);
        idx += 1;
    }
    let mut samples = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        for _ in 0..batch {
            f(idx);
            idx += 1;
        }
        samples.push(t.elapsed().as_nanos() as f64 / batch as f64);
    }
    samples
}

/// `measure` with `PERF_N` / `PERF_WARMUP`, then `report`.
pub fn bench(group: &str, name: &str, batch: usize, f: impl FnMut(usize)) {
    let (n, warmup) = iters();
    let samples = measure(batch, n, warmup, f);
    report(group, name, &samples, batch, warmup, "");
}
