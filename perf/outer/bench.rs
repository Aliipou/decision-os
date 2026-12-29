//! Interleaved measurements of the outer layers (model proxy, MCP proxy) of two builds of
//! `decision-os`. Standard library only, Linux only (reads /proc):
//!   rustc --edition 2024 -O perf/outer/bench.rs -o outer-bench
//!   outer-bench model --bin old=PATH --bin new=PATH --out results.jsonl
//!   outer-bench mcp   --bin old=PATH --bin new=PATH --out results.jsonl
//! The program is its own fake model API, its own client and its own stub MCP server. Every
//! round sends one request to each build, in an order that rotates, so a slow moment of the
//! machine hits all of them. Every reply is compared byte by byte with what was sent.
//! `ATTACH='perf record ... -p {pid} -o {name}.data'` runs a profiler next to each series.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const POLICY: &str = "profile = \"open\"\nask_timeout_seconds = 1\n\n[[rule]]\ntool = \"rm\"\ndecision = \"deny\"\nreason = \"never\"\n\n[[rule]]\nserver = \"github\"\ntool = \"*\"\nargs = { repo = [\"me/*\", \"team/public-*\"] }\ndecision = \"allow\"\n\n[[rule]]\ntool = \"write_file\"\nargs = { path = [\"/home/u/projects/*\"] }\ndecision = \"allow\"\n";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("stub-mcp") => stub_mcp(),
        Some("model") => model(&Opts::parse(rest)),
        Some("mcp") => mcp(&Opts::parse(rest)),
        _ => {
            eprintln!("usage: outer-bench model|mcp --bin label=path... --out file");
            std::process::exit(2);
        }
    }
}

struct Opts {
    bins: Vec<(String, PathBuf)>,
    out: Option<PathBuf>,
    dir: PathBuf,
    scale: f64,
    only: Option<String>,
}

impl Opts {
    fn parse(args: &[String]) -> Opts {
        let mut o = Opts {
            bins: Vec::new(),
            out: None,
            dir: std::env::temp_dir(),
            scale: 1.0,
            only: None,
        };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let v = it.next().expect("a value after each flag").clone();
            match a.as_str() {
                "--bin" => {
                    let (l, p) = v.split_once('=').expect("--bin label=path");
                    o.bins.push((l.to_owned(), PathBuf::from(p)));
                }
                "--out" => o.out = Some(PathBuf::from(v)),
                "--dir" => o.dir = PathBuf::from(v),
                "--scale" => o.scale = v.parse().expect("--scale number"),
                "--only" => o.only = Some(v),
                _ => panic!("unknown flag {a}"),
            }
        }
        assert!(!o.bins.is_empty(), "at least one --bin");
        o
    }

    fn wants(&self, name: &str) -> bool {
        self.only.as_deref().is_none_or(|o| name.contains(o))
    }

    fn n(&self, n: usize) -> usize {
        ((n as f64 * self.scale) as usize).max(3)
    }

    fn record(&self, line: &str) {
        println!("{line}");
        if let Some(p) = &self.out {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .unwrap();
            writeln!(f, "{line}").unwrap();
        }
    }
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(f64::total_cmp);
    let rank = ((p / 100.0) * v.len() as f64).ceil() as usize;
    v[rank.clamp(1, v.len()) - 1]
}

fn us(d: Duration) -> f64 {
    d.as_nanos() as f64 / 1000.0
}

// ------------------------------------------------------------------ the gateway process

struct Proc {
    child: Child,
    attached: Option<Child>,
}

impl Proc {
    fn new(child: Child, name: &str) -> Proc {
        let attached = std::env::var("ATTACH").ok().map(|t| {
            let cmd = t
                .replace("{pid}", &child.id().to_string())
                .replace("{name}", name);
            let c = Command::new("sh")
                .args(["-c", &format!("exec {cmd}")])
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            std::thread::sleep(Duration::from_millis(700));
            c
        });
        Proc { child, attached }
    }

    fn status_kb(&self, key: &str) -> u64 {
        std::fs::read_to_string(format!("/proc/{}/status", self.child.id()))
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|x| x.parse().ok())
            .unwrap_or(0)
    }

    /// utime + stime in microseconds (10 ms ticks, so only sums over a series mean anything).
    fn cpu_us(&self) -> f64 {
        let s =
            std::fs::read_to_string(format!("/proc/{}/stat", self.child.id())).unwrap_or_default();
        let rest = s.rfind(')').map_or("", |i| &s[i + 2..]);
        let f: Vec<&str> = rest.split_whitespace().collect();
        let t = |i: usize| f.get(i).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
        (t(11) + t(12)) * 10_000.0
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        if let Some(mut a) = self.attached.take() {
            let _ = Command::new("kill")
                .args(["-INT", &a.id().to_string()])
                .status();
            let _ = a.wait();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn home(dir: &Path, name: &str) -> PathBuf {
    let d = dir.join(format!("dos-outer-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("policy.toml"), POLICY).unwrap();
    d
}

// ------------------------------------------------------------------ the fake model API

/// One reply: its events (or one JSON body) and where the first tool-call event starts.
struct Reply {
    parts: Vec<Vec<u8>>,
    first_tool: Option<usize>,
    json: bool,
}

#[derive(Clone, Copy)]
struct Sc {
    name: &'static str,
    events: usize,
    gap_us: u64,
    size: usize,
    tool: bool,
    json: bool,
    n: usize,
    conc: usize,
}

fn reply(events: usize, size: usize, tool: bool, json: bool) -> Reply {
    let pad = "x".repeat(size);
    if json {
        let calls = if tool {
            r#","tool_calls":[{"id":"a","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"/ok\"}"}}]"#
        } else {
            ""
        };
        let text = pad.repeat(events.max(1));
        let body = format!(
            r#"{{"id":"c","object":"chat.completion","model":"m","choices":[{{"index":0,"finish_reason":"stop","message":{{"role":"assistant","content":"{text}"{calls}}}}}]}}"#
        );
        return Reply {
            parts: vec![body.into_bytes()],
            first_tool: None,
            json,
        };
    }
    let ev = |delta: &str, fin: &str| {
        format!(
            "data: {{\"id\":\"c\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"m\",\"choices\":[{{\"index\":0,\"delta\":{delta},\"finish_reason\":{fin}}}]}}\n\n"
        )
        .into_bytes()
    };
    let mut parts = Vec::new();
    for i in 0..events {
        let role = if i == 0 {
            "\"role\":\"assistant\","
        } else {
            ""
        };
        parts.push(ev(&format!("{{{role}\"content\":\"{pad}{i}\"}}"), "null"));
    }
    let mut first_tool = None;
    if tool {
        first_tool = Some(parts.len());
        parts.push(ev(r#"{"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"read_file","arguments":""}}]}"#, "null"));
        parts.push(ev(
            r#"{"tool_calls":[{"index":0,"function":{"arguments":"{\"path\":"}}]}"#,
            "null",
        ));
        parts.push(ev(
            r#"{"tool_calls":[{"index":0,"function":{"arguments":"\"/ok\"}"}}]}"#,
            "null",
        ));
        parts.push(ev("{}", "\"tool_calls\""));
    } else {
        parts.push(ev("{}", "\"stop\""));
    }
    parts.push(b"data: [DONE]\n\n".to_vec());
    Reply {
        parts,
        first_tool,
        json,
    }
}

type Sends = Arc<Mutex<HashMap<u64, Vec<Instant>>>>;

fn head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

fn serve_one(mut s: TcpStream, sends: &Sends) -> Option<()> {
    s.set_nodelay(true).ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let end = loop {
        if let Some(i) = head_end(&buf) {
            break i;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    let want: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    while buf.len() < end + 4 + want {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let query = head.split(' ').nth(1)?.split_once('?')?.1.to_owned();
    let get = |k: &str| -> u64 {
        query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(a, _)| *a == k)
            .map_or(0, |(_, v)| v.parse().unwrap())
    };
    let r = reply(
        get("events") as usize,
        get("size") as usize,
        get("tool") == 1,
        get("json") == 1,
    );
    let gap = Duration::from_micros(get("gap"));
    let mut at = Vec::with_capacity(r.parts.len());
    if r.json {
        let h = format!(
            "HTTP/1.0 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
            r.parts[0].len()
        );
        s.write_all(&[h.as_bytes(), &r.parts[0]].concat()).ok()?;
    } else {
        s.write_all(b"HTTP/1.0 200 OK\r\ncontent-type: text/event-stream\r\n\r\n")
            .ok()?;
        if gap.is_zero() {
            s.write_all(&r.parts.concat()).ok()?;
        } else {
            for (i, p) in r.parts.iter().enumerate() {
                if i > 0 {
                    std::thread::sleep(gap);
                }
                at.push(Instant::now());
                if i + 1 == r.parts.len() {
                    // Before the last write: a proxy may answer without waiting for EOF.
                    sends
                        .lock()
                        .unwrap()
                        .insert(get("id"), std::mem::take(&mut at));
                }
                s.write_all(p).ok()?;
            }
        }
    }
    Some(())
}

fn start_upstream() -> (SocketAddr, Sends) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let sends: Sends = Arc::default();
    let s2 = Arc::clone(&sends);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let s3 = Arc::clone(&s2);
            std::thread::spawn(move || serve_one(s, &s3));
        }
    });
    (addr, sends)
}

// ------------------------------------------------------------------ the client

#[derive(Default)]
struct Sample {
    /// Request start to the first byte of the reply body.
    ttfb: f64,
    /// Request start to the end of the reply.
    total: f64,
    /// Per event: the fake API wrote it, to the client had all of it (paced series only).
    lags: Vec<f64>,
    ok: bool,
}

/// The body of a raw HTTP reply and, for each run of body bytes, (raw offset, body offset).
fn decode(raw: &[u8]) -> Option<(Vec<u8>, Vec<(usize, usize)>)> {
    let end = head_end(raw)?;
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    if !head.lines().next()?.contains(" 200 ") {
        return None;
    }
    let mut at = end + 4;
    if !head.contains("transfer-encoding: chunked") {
        return Some((raw[at..].to_vec(), vec![(at, 0)]));
    }
    let (mut body, mut runs) = (Vec::new(), Vec::new());
    loop {
        let eol = raw[at..].windows(2).position(|w| w == b"\r\n")? + at;
        let n = usize::from_str_radix(std::str::from_utf8(&raw[at..eol]).ok()?, 16).ok()?;
        at = eol + 2;
        if n == 0 {
            return Some((body, runs));
        }
        runs.push((at, body.len()));
        body.extend_from_slice(raw.get(at..at + n)?);
        at += n + 2;
    }
}

fn request(addr: SocketAddr, sc: &Sc, id: u64, sends: &Sends) -> Sample {
    let want = reply(sc.events, sc.size, sc.tool, sc.json);
    let target = format!(
        "/chat/completions?events={}&gap={}&size={}&tool={}&json={}&id={id}",
        sc.events,
        sc.gap_us,
        sc.size,
        u8::from(sc.tool),
        u8::from(sc.json)
    );
    let body = r#"{"model":"m","stream":true,"messages":[]}"#;
    let req = format!(
        "POST {target} HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let t0 = Instant::now();
    let Ok(mut s) = TcpStream::connect(addr) else {
        return Sample::default();
    };
    let _ = s.set_nodelay(true);
    if s.write_all(req.as_bytes()).is_err() {
        return Sample::default();
    }
    let mut raw = Vec::new();
    let mut marks: Vec<(usize, Instant)> = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                marks.push((raw.len(), Instant::now()));
            }
        }
    }
    let total = t0.elapsed();
    let Some((got, runs)) = decode(&raw) else {
        return Sample::default();
    };
    // When the client had the body byte at offset `o`.
    let seen = |o: usize| -> Option<Instant> {
        let i = runs.partition_point(|(_, b)| *b <= o).checked_sub(1)?;
        let r = runs[i].0 + (o - runs[i].1);
        let m = marks.partition_point(|(len, _)| *len <= r);
        marks.get(m).map(|(_, t)| *t)
    };
    let mut out = Sample {
        ttfb: seen(0).map_or(f64::NAN, |t| us(t - t0)),
        total: us(total),
        lags: Vec::new(),
        ok: got == want.parts.concat(),
    };
    if sc.gap_us > 0
        && let Some(at) = sends.lock().unwrap().remove(&id)
    {
        let mut o = 0;
        for (i, p) in want.parts.iter().enumerate() {
            o += p.len();
            // Text events only: tool-call events are held on purpose.
            if want.first_tool.is_some_and(|f| i >= f) {
                break;
            }
            if let (Some(t), Some(sent)) = (seen(o - 1), at.get(i)) {
                out.lags.push(us(t.saturating_duration_since(*sent)));
            }
        }
    }
    out
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_proxy(bin: &Path, up: SocketAddr, home: &Path, name: &str) -> (Proc, SocketAddr) {
    let port = free_port();
    let child = Command::new(bin)
        .args(["model-proxy", "--client", "perf", "--upstream"])
        .arg(format!("http://{up}"))
        .arg("--home")
        .arg(home)
        .args(["--port", &port.to_string()])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let t = Instant::now();
    while TcpStream::connect(addr).is_err() {
        assert!(t.elapsed() < Duration::from_secs(20), "proxy did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(50));
    (Proc::new(child, name), addr)
}

fn model(o: &Opts) {
    let base = Sc {
        name: "",
        events: 0,
        gap_us: 0,
        size: 24,
        tool: false,
        json: false,
        n: 0,
        conc: 1,
    };
    #[rustfmt::skip]
    let scenarios = [
        Sc { name: "sse_text_100ev_10ms", events: 100, gap_us: 10_000, n: 20, ..base },
        Sc { name: "sse_text_50ev_2ms", events: 50, gap_us: 2_000, n: 100, ..base },
        Sc { name: "sse_text_then_tool_50ev_2ms", events: 50, gap_us: 2_000, tool: true, n: 100, ..base },
        Sc { name: "sse_tool_only_2ms", events: 0, gap_us: 2_000, tool: true, n: 100, ..base },
        Sc { name: "sse_burst_500ev", events: 500, n: 400, ..base },
        Sc { name: "sse_burst_10MB", events: 20_000, size: 400, n: 10, ..base },
        Sc { name: "json_text", events: 50, json: true, n: 400, ..base },
        Sc { name: "json_tool", events: 50, json: true, tool: true, n: 200, ..base },
        Sc { name: "sse_text_50ev_2ms_c32", events: 50, gap_us: 2_000, n: 960, conc: 32, ..base },
        Sc { name: "sse_burst_500ev_c32", events: 500, n: 3200, conc: 32, ..base },
    ];
    let (up, sends) = start_upstream();
    let mut id = 0u64;
    let mut bad_total = 0usize;
    for sc in scenarios.iter().filter(|s| o.wants(s.name)) {
        let mut sides: Vec<(String, Option<Proc>, SocketAddr, Option<PathBuf>)> =
            vec![("direct".into(), None, up, None)];
        for (l, p) in &o.bins {
            let h = home(&o.dir, &format!("{l}-{}", sc.name));
            let (proc_, addr) = start_proxy(p, up, &h, &format!("model.{l}.{}", sc.name));
            sides.push((l.clone(), Some(proc_), addr, Some(h)));
        }
        let n = o.n(sc.n);
        let warm = (n / 10).clamp(2, 50);
        let k = sides.len();
        let mut res: Vec<Vec<Sample>> = (0..k).map(|_| Vec::new()).collect();
        let mut wall = vec![0f64; k];
        for (_, _, addr, _) in &sides {
            for _ in 0..warm {
                id += 1;
                request(*addr, sc, id, &sends);
            }
        }
        let cpu0: Vec<f64> = sides
            .iter()
            .map(|s| s.1.as_ref().map_or(0.0, Proc::cpu_us))
            .collect();
        let rounds = n / sc.conc;
        for r in 0..rounds {
            for j in 0..k {
                let i = (r + j) % k;
                let addr = sides[i].2;
                let t = Instant::now();
                if sc.conc == 1 {
                    id += 1;
                    res[i].push(request(addr, sc, id, &sends));
                } else {
                    let hs: Vec<_> = (0..sc.conc)
                        .map(|_| {
                            id += 1;
                            let (sc, id, sends) = (*sc, id, Arc::clone(&sends));
                            std::thread::spawn(move || request(addr, &sc, id, &sends))
                        })
                        .collect();
                    res[i].extend(hs.into_iter().map(|h| h.join().unwrap()));
                }
                wall[i] += t.elapsed().as_secs_f64();
            }
        }
        for (i, (label, p, _, h)) in sides.iter().enumerate() {
            let s = &res[i];
            let bad = s.iter().filter(|x| !x.ok).count();
            bad_total += bad;
            let mut ttfb: Vec<f64> = s.iter().filter(|x| x.ok).map(|x| x.ttfb).collect();
            let mut total: Vec<f64> = s.iter().filter(|x| x.ok).map(|x| x.total).collect();
            let mut lags: Vec<f64> = s.iter().flat_map(|x| x.lags.iter().copied()).collect();
            let cpu = p.as_ref().map_or(0.0, |p| p.cpu_us() - cpu0[i]) / s.len() as f64;
            let hwm = p.as_ref().map_or(0, |p| p.status_kb("VmHWM:"));
            o.record(&format!(
                "{{\"group\":\"model\",\"scenario\":\"{}\",\"side\":\"{label}\",\"n\":{},\"conc\":{},\"bad\":{bad},\"ttfb_us_p50\":{:.1},\"ttfb_us_p99\":{:.1},\"total_us_p50\":{:.1},\"total_us_p99\":{:.1},\"lag_us_p50\":{},\"lag_us_p99\":{},\"req_per_s\":{:.1},\"cpu_us_per_req\":{cpu:.1},\"vmhwm_kb\":{hwm}}}",
                sc.name,
                s.len(),
                sc.conc,
                pct(&mut ttfb, 50.0),
                pct(&mut ttfb, 99.0),
                pct(&mut total, 50.0),
                pct(&mut total, 99.0),
                num(pct(&mut lags, 50.0)),
                num(pct(&mut lags, 99.0)),
                s.len() as f64 / wall[i],
            ));
            if let Some(h) = h {
                let _ = std::fs::remove_dir_all(h);
            }
        }
    }
    assert_eq!(bad_total, 0, "some replies were not what was sent");
}

fn num(x: f64) -> String {
    if x.is_finite() {
        format!("{x:.1}")
    } else {
        "null".into()
    }
}

// ------------------------------------------------------------------ MCP

fn field_u64(line: &str, key: &str) -> u64 {
    line.find(key)
        .map(|i| {
            line[i + key.len()..]
                .trim_start_matches([':', ' '])
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|d| d.parse().ok())
        .unwrap_or(0)
}

/// Answers every request with `size` bytes of text; `tools/list` with 40 tools.
fn stub_mcp() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines().map_while(Result::ok) {
        if !line.contains("\"id\"") {
            continue;
        }
        let id = field_u64(&line, "\"id\"");
        let mut r = format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{");
        if line.contains("\"tools/list\"") {
            r.push_str("\"tools\":[");
            for i in 0..40 {
                let _ = write!(
                    r,
                    "{}{{\"name\":\"tool_{i}\",\"description\":\"does {i}\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"path\":{{\"type\":\"string\"}}}}}},\"annotations\":{{\"readOnlyHint\":true}}}}",
                    if i > 0 { "," } else { "" }
                );
            }
            r.push(']');
        } else {
            let n = field_u64(&line, "\"size\"") as usize;
            let _ = write!(
                r,
                "\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}]",
                "word \\n ".repeat(n / 8)
            );
        }
        r.push_str("}}\n");
        if out
            .write_all(r.as_bytes())
            .and_then(|()| out.flush())
            .is_err()
        {
            return;
        }
    }
}

struct Session {
    proc_: Proc,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
    next: u64,
}

impl Session {
    fn start(bin: Option<&Path>, home: &Path, path: &str, name: &str) -> Session {
        let me = std::env::current_exe().unwrap();
        let mut c = match bin {
            None => {
                let mut c = Command::new(&me);
                c.arg("stub-mcp");
                c
            }
            Some(b) => {
                let mut c = Command::new(b);
                c.args(["mcp-proxy", "--home"])
                    .arg(home)
                    .args(["--client", "perf", "--server", "fake", "--path", path, "--"])
                    .arg(&me)
                    .arg("stub-mcp");
                c
            }
        };
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Session {
            proc_: Proc::new(child, name),
            stdin,
            out,
            next: 0,
        }
    }

    fn rpc(&mut self, method: &str, params: &str) -> (f64, String) {
        self.next += 1;
        let id = self.next;
        let msg = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{params}}}\n"
        );
        let mut line = String::new();
        let t = Instant::now();
        self.stdin.write_all(msg.as_bytes()).unwrap();
        self.stdin.flush().unwrap();
        let n = self.out.read_line(&mut line).unwrap();
        let d = us(t.elapsed());
        assert!(n > 0, "the gateway closed its output");
        assert_eq!(field_u64(&line, "\"id\""), id, "reply to another request");
        (d, line)
    }
}

fn mcp(o: &Opts) {
    struct M {
        name: &'static str,
        method: &'static str,
        params: &'static str,
        path: &'static str,
        n: usize,
    }
    const SMALL: &str = r#"{"name":"read_file","arguments":{"path":"/tmp/x","size":64}}"#;
    const RM: &str = r#"{"name":"rm","arguments":{"path":"/tmp/x"}}"#;
    #[rustfmt::skip]
    let scenarios = [
        M { name: "relay_64B", method: "prompts/get", params: r#"{"size":64}"#, path: "trusted", n: 5000 },
        M { name: "relay_64KB", method: "prompts/get", params: r#"{"size":65536}"#, path: "trusted", n: 2000 },
        M { name: "relay_1MB", method: "prompts/get", params: r#"{"size":1048576}"#, path: "trusted", n: 200 },
        M { name: "tools_list_40", method: "tools/list", params: "{}", path: "trusted", n: 1000 },
        M { name: "call_denied", method: "tools/call", params: RM, path: "trusted", n: 800 },
        M { name: "call_allowed_legacy", method: "tools/call", params: SMALL, path: "legacy", n: 800 },
        M { name: "call_allowed_trusted", method: "tools/call", params: SMALL, path: "trusted", n: 800 },
        M { name: "call_allowed_trusted_64KB", method: "tools/call", params: r#"{"name":"read_file","arguments":{"path":"/tmp/x","size":65536}}"#, path: "trusted", n: 400 },
    ];
    for sc in scenarios.iter().filter(|s| o.wants(s.name)) {
        let mut sides: Vec<(String, Session, PathBuf)> = Vec::new();
        let h = home(&o.dir, "stub");
        sides.push((
            "direct".into(),
            Session::start(None, &h, sc.path, "stub"),
            h,
        ));
        for (l, p) in &o.bins {
            let h = home(&o.dir, &format!("{l}-{}", sc.name));
            let s = Session::start(Some(p), &h, sc.path, &format!("mcp.{l}.{}", sc.name));
            sides.push((l.clone(), s, h));
        }
        let n = o.n(sc.n);
        for (label, s, _) in &mut sides {
            for _ in 0..(n / 10).max(5) {
                let (_, line) = s.rpc(sc.method, sc.params);
                if sc.name == "call_denied" && label != "direct" {
                    assert!(
                        line.contains("refused") || line.contains("blocked"),
                        "{line}"
                    );
                } else {
                    assert!(
                        line.contains("\"result\"") && !line.contains("isError"),
                        "{line}"
                    );
                }
            }
        }
        let k = sides.len();
        let cpu0: Vec<f64> = sides.iter().map(|s| s.1.proc_.cpu_us()).collect();
        let mut res: Vec<Vec<f64>> = (0..k).map(|_| Vec::with_capacity(n)).collect();
        for r in 0..n {
            for j in 0..k {
                let i = (r + j) % k;
                res[i].push(sides[i].1.rpc(sc.method, sc.params).0);
            }
        }
        for (i, (label, s, h)) in sides.iter().enumerate() {
            let v = &mut res[i];
            let mean = v.iter().sum::<f64>() / v.len() as f64;
            o.record(&format!(
                "{{\"group\":\"mcp\",\"scenario\":\"{}\",\"side\":\"{label}\",\"n\":{n},\"us_p50\":{:.1},\"us_p99\":{:.1},\"us_mean\":{mean:.1},\"cpu_us_per_req\":{:.1},\"vmhwm_kb\":{}}}",
                sc.name,
                pct(v, 50.0),
                pct(v, 99.0),
                (s.proc_.cpu_us() - cpu0[i]) / n as f64,
                s.proc_.status_kb("VmHWM:"),
            ));
            let _ = std::fs::remove_dir_all(h);
        }
    }
}
