//! Head-to-head micro benchmarks for implementation choices (CI only).
//! Every row: p50/p95/p99, ops/s, allocations and bytes allocated per op (counting
//! allocator), plus a size where it applies (encoded bytes, input bytes, disk bytes per op).
//! Run twice: `cargo run --release` (system allocator) and `--features mimalloc`.
//! Env: PERF_N, PERF_WARMUP (default 1000/200), PERF_STORE_N (default 2000),
//! PERF_DISK_DIR (stores; default temp dir), PERF_OUT (JSON lines).

#[path = "../../stats.rs"]
mod stats;

use std::alloc::{GlobalAlloc, Layout};
use std::hint::black_box;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

// ---------- counting allocator over the selected backend ----------

#[cfg(feature = "mimalloc")]
type Backend = mimalloc::MiMalloc;
#[cfg(feature = "mimalloc")]
const BACKEND: Backend = mimalloc::MiMalloc;
#[cfg(feature = "mimalloc")]
const ALLOC_NAME: &str = "mimalloc";
#[cfg(not(feature = "mimalloc"))]
type Backend = std::alloc::System;
#[cfg(not(feature = "mimalloc"))]
const BACKEND: Backend = std::alloc::System;
#[cfg(not(feature = "mimalloc"))]
const ALLOC_NAME: &str = "system";

struct Counting(Backend);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

// SAFETY: forwards every call unchanged to the backend allocator; only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(l.size() as u64, Relaxed);
        unsafe { self.0.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { self.0.dealloc(p, l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(l.size() as u64, Relaxed);
        unsafe { self.0.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        BYTES.fetch_add(n as u64, Relaxed);
        unsafe { self.0.realloc(p, l, n) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting(BACKEND);

/// Measures and reports one row. `extra` is appended to the JSON (starts with ',').
fn row(name: &str, batch: usize, n: usize, warmup: usize, extra: &str, f: impl FnMut(usize)) {
    let a0 = ALLOCS.load(Relaxed);
    let b0 = BYTES.load(Relaxed);
    let samples = stats::measure(batch, n, warmup, f);
    let ops = ((n + warmup) * batch) as f64;
    let allocs = (ALLOCS.load(Relaxed) - a0) as f64 / ops;
    let bytes = (BYTES.load(Relaxed) - b0) as f64 / ops;
    // samples Vec itself: one allocation outside f; negligible over >= 1200 ops.
    let ex = format!(",\"allocator\":\"{ALLOC_NAME}\",\"allocs_per_op\":{allocs:.2},\"alloc_bytes_per_op\":{bytes:.1}{extra}");
    stats::report("choice", &format!("{name}@{ALLOC_NAME}"), &samples, batch, warmup, &ex);
}

fn std_row(name: &str, batch: usize, extra: &str, f: impl FnMut(usize)) {
    let (n, w) = stats::iters();
    row(name, batch, n, w, extra, f);
}

// ---------- inputs ----------

const ACTION: &str = r#"{"actor":"alice","tool":"send","action_purpose":"support","data_labels":["b","a"],"nonce":"n1","payload":{"to":"x","amt":5,"note":"hello world","path":"/home/u/docs/report.txt"}}"#;

fn big_doc() -> String {
    let mut fields = Vec::new();
    for i in 0..60 {
        fields.push(format!(
            "\"field_{i:02}\":{{\"name\":\"value number {i}\",\"n\":{},\"tags\":[\"a{i}\",\"b{i}\"],\"ok\":{}}}",
            i * 37,
            i % 2 == 0
        ));
    }
    format!("{{\"actor\":\"alice\",\"tool\":\"bulk\",\"payload\":{{{}}}}}", fields.join(","))
}

// ---------- deterministic CBOR (RFC 8949 4.2.1: map keys sorted by encoded bytes) ----------

/// Text keys: encoded-bytes order == shorter first, then bytewise.
fn key_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.as_bytes().cmp(b.as_bytes()))
}

fn to_ciborium(v: &serde_json::Value) -> ciborium::Value {
    use serde_json::Value as J;
    match v {
        J::Null => ciborium::Value::Null,
        J::Bool(b) => ciborium::Value::Bool(*b),
        J::Number(n) => match n.as_i64() {
            Some(i) => ciborium::Value::Integer(i.into()),
            None => ciborium::Value::Float(n.as_f64().unwrap_or(0.0)),
        },
        J::String(s) => ciborium::Value::Text(s.clone()),
        J::Array(a) => ciborium::Value::Array(a.iter().map(to_ciborium).collect()),
        J::Object(m) => {
            let mut kv: Vec<(&String, &J)> = m.iter().collect();
            kv.sort_by(|a, b| key_order(a.0, b.0));
            ciborium::Value::Map(
                kv.into_iter()
                    .map(|(k, v)| (ciborium::Value::Text(k.clone()), to_ciborium(v)))
                    .collect(),
            )
        }
    }
}

fn mc_encode(e: &mut minicbor::Encoder<Vec<u8>>, v: &serde_json::Value) {
    use serde_json::Value as J;
    match v {
        J::Null => {
            e.null().unwrap();
        }
        J::Bool(b) => {
            e.bool(*b).unwrap();
        }
        J::Number(n) => match n.as_i64() {
            Some(i) => {
                e.i64(i).unwrap();
            }
            None => {
                e.f64(n.as_f64().unwrap_or(0.0)).unwrap();
            }
        },
        J::String(s) => {
            e.str(s).unwrap();
        }
        J::Array(a) => {
            e.array(a.len() as u64).unwrap();
            for x in a {
                mc_encode(e, x);
            }
        }
        J::Object(m) => {
            let mut kv: Vec<(&String, &J)> = m.iter().collect();
            kv.sort_by(|a, b| key_order(a.0, b.0));
            e.map(kv.len() as u64).unwrap();
            for (k, x) in kv {
                e.str(k).unwrap();
                mc_encode(e, x);
            }
        }
    }
}

/// Generic decode into serde_json::Value (what a gateway would need to inspect).
fn mc_decode(d: &mut minicbor::Decoder<'_>) -> serde_json::Value {
    use minicbor::data::Type as T;
    use serde_json::Value as J;
    match d.datatype().unwrap() {
        T::Null => {
            d.skip().unwrap();
            J::Null
        }
        T::Bool => J::Bool(d.bool().unwrap()),
        T::U8 | T::U16 | T::U32 | T::U64 => J::from(d.u64().unwrap()),
        T::I8 | T::I16 | T::I32 | T::I64 => J::from(d.i64().unwrap()),
        T::F16 | T::F32 | T::F64 => J::from(d.f64().unwrap()),
        T::String => J::String(d.str().unwrap().to_owned()),
        T::Array => {
            let n = d.array().unwrap().unwrap_or(0);
            J::Array((0..n).map(|_| mc_decode(d)).collect())
        }
        T::Map => {
            let n = d.map().unwrap().unwrap_or(0);
            let mut m = serde_json::Map::new();
            for _ in 0..n {
                let k = d.str().unwrap().to_owned();
                m.insert(k, mc_decode(d));
            }
            J::Object(m)
        }
        other => panic!("unexpected CBOR type {other:?}"),
    }
}

fn encoding(label: &str, json: &str) {
    let jv: serde_json::Value = serde_json::from_str(json).unwrap();
    // current: dos-core strict parse + RFC 8785 JCS
    let cv = dos_core::canon::parse_strict(json.as_bytes()).unwrap();
    let jcs = dos_core::canon::to_jcs(&cv).unwrap();
    let ex = format!(",\"out_bytes\":{}", jcs.len());
    std_row(&format!("enc.{label}.jcs_dos_core.encode"), 1, &ex, |_| {
        black_box(dos_core::canon::to_jcs(black_box(&cv)).unwrap());
    });
    std_row(&format!("enc.{label}.jcs_dos_core.decode_strict"), 1, &ex, |_| {
        black_box(dos_core::canon::parse_strict(black_box(&jcs)).unwrap());
    });
    std_row(&format!("enc.{label}.jcs_dos_core.canonicalize_bytes"), 1, &ex, |_| {
        black_box(dos_core::canon::canonicalize(black_box(json.as_bytes())).unwrap());
    });
    // serde_json (non-canonical reference: no key re-sorting beyond BTreeMap, no strictness)
    let sj = serde_json::to_vec(&jv).unwrap();
    let ex = format!(",\"out_bytes\":{}", sj.len());
    std_row(&format!("enc.{label}.serde_json_ref.encode"), 1, &ex, |_| {
        black_box(serde_json::to_vec(black_box(&jv)).unwrap());
    });
    std_row(&format!("enc.{label}.serde_json_ref.decode"), 1, &ex, |_| {
        black_box(serde_json::from_slice::<serde_json::Value>(black_box(&sj)).unwrap());
    });
    // ciborium, deterministic key order (conversion + sort is part of encode)
    let mut cb = Vec::new();
    ciborium::into_writer(&to_ciborium(&jv), &mut cb).unwrap();
    let ex = format!(",\"out_bytes\":{}", cb.len());
    std_row(&format!("enc.{label}.cbor_ciborium.encode"), 1, &ex, |_| {
        let mut out = Vec::with_capacity(256);
        ciborium::into_writer(&to_ciborium(black_box(&jv)), &mut out).unwrap();
        black_box(out);
    });
    std_row(&format!("enc.{label}.cbor_ciborium.decode"), 1, &ex, |_| {
        black_box(ciborium::from_reader::<ciborium::Value, _>(black_box(&cb[..])).unwrap());
    });
    // minicbor, deterministic key order
    let mut enc = minicbor::Encoder::new(Vec::new());
    mc_encode(&mut enc, &jv);
    let mb = enc.into_writer();
    assert_eq!(mb, cb, "ciborium and minicbor deterministic encodings differ");
    let ex = format!(",\"out_bytes\":{}", mb.len());
    std_row(&format!("enc.{label}.cbor_minicbor.encode"), 1, &ex, |_| {
        let mut enc = minicbor::Encoder::new(Vec::with_capacity(256));
        mc_encode(&mut enc, black_box(&jv));
        black_box(enc.into_writer());
    });
    std_row(&format!("enc.{label}.cbor_minicbor.decode"), 1, &ex, |_| {
        black_box(mc_decode(&mut minicbor::Decoder::new(black_box(&mb))));
    });
}

fn hashing() {
    use sha2::Digest;
    let sha_ni = std::fs::read_to_string("/proc/cpuinfo")
        .map(|s| s.contains(" sha_ni"))
        .unwrap_or(false);
    for size in [64usize, 190, 4096, 65536] {
        let data = vec![0x5au8; size];
        let ex = format!(",\"in_bytes\":{size},\"cpu_sha_ni\":{sha_ni}");
        std_row(&format!("hash.{size}B.sha256_sha2"), 1, &ex, |_| {
            black_box(sha2::Sha256::digest(black_box(&data)));
        });
        std_row(&format!("hash.{size}B.blake3"), 1, &ex, |_| {
            black_box(blake3::hash(black_box(&data)));
        });
    }
}

fn ed25519() {
    use ed25519_dalek::{Signer, SigningKey};
    let jcs = dos_core::canon::canonicalize(ACTION.as_bytes()).unwrap();
    let max = 64usize;
    let keys: Vec<SigningKey> = (0..max).map(|i| SigningKey::from_bytes(&[i as u8 + 1; 32])).collect();
    let vks: Vec<_> = keys.iter().map(|k| k.verifying_key()).collect();
    let msgs: Vec<Vec<u8>> = (0..max).map(|i| [&jcs[..], &[i as u8][..]].concat()).collect();
    let sigs: Vec<_> = keys.iter().zip(&msgs).map(|(k, m)| k.sign(m)).collect();
    std_row("ed25519.verify_strict_single", 1, "", |_| {
        vks[0].verify_strict(black_box(&msgs[0]), black_box(&sigs[0])).unwrap();
    });
    std_row("ed25519.verify_single_nonstrict", 1, "", |_| {
        use ed25519_dalek::Verifier;
        vks[0].verify(black_box(&msgs[0]), black_box(&sigs[0])).unwrap();
    });
    let (n, w) = stats::iters();
    for b in [8usize, 64] {
        let m: Vec<&[u8]> = msgs[..b].iter().map(|x| x.as_slice()).collect();
        // per-signature time: one sample = one batch call, divided by b
        let a0 = ALLOCS.load(Relaxed);
        let mut samples = stats::measure(1, n / 4 + 1, w / 4 + 1, |_| {
            ed25519_dalek::verify_batch(black_box(&m), &sigs[..b], &vks[..b]).unwrap();
        });
        let calls = (n / 4 + 1 + w / 4 + 1) as f64;
        let allocs = (ALLOCS.load(Relaxed) - a0) as f64 / calls / b as f64;
        for s in &mut samples {
            *s /= b as f64;
        }
        stats::report(
            "choice",
            &format!("ed25519.verify_batch{b}_per_sig@{ALLOC_NAME}"),
            &samples,
            b,
            w / 4 + 1,
            &format!(",\"allocator\":\"{ALLOC_NAME}\",\"allocs_per_op\":{allocs:.2},\"batch_size\":{b},\"note\":\"per signature; batch verify is not verify_strict\""),
        );
    }
}

// ---------- spend-once stores ----------

fn dir_bytes(d: &Path) -> u64 {
    std::fs::read_dir(d)
        .map(|it| {
            it.flatten()
                .map(|e| {
                    let m = e.metadata().map(|m| (m.is_dir(), m.len())).unwrap_or((false, 0));
                    if m.0 { dir_bytes(&e.path()) } else { m.1 }
                })
                .sum()
        })
        .unwrap_or(0)
}

fn fresh(base: &Path, name: &str) -> PathBuf {
    let d = base.join(format!("choices-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const GROUP: usize = 32;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn stores() {
    use dos_core::store::{Spend, SpentStore};
    let base = std::env::var("PERF_DISK_DIR").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
    let n = stats::env_usize("PERF_STORE_N", 2000);
    let w = n / 10;
    let exp = now_ms() + 86_400_000;
    let tok = |i: usize| format!("tok-{i:08}");
    let finish = |name: &str, d: &Path, batch: usize, samples_fn: &mut dyn FnMut() -> Vec<f64>| {
        let a0 = ALLOCS.load(Relaxed);
        let samples = samples_fn();
        let ops = ((n + w) * batch) as f64;
        let allocs = (ALLOCS.load(Relaxed) - a0) as f64 / ops;
        let disk = dir_bytes(d) as f64 / ops;
        stats::report(
            "choice",
            &format!("{name}@{ALLOC_NAME}"),
            &samples,
            batch,
            w,
            &format!(",\"allocator\":\"{ALLOC_NAME}\",\"allocs_per_op\":{allocs:.2},\"disk_bytes_per_op\":{disk:.1},\"group\":{batch}"),
        );
        let _ = std::fs::remove_dir_all(d);
    };

    // current: dos-store SqliteSpentStore (WAL, synchronous=FULL, one commit per spend)
    let d = fresh(&base, "cur-sqlite");
    let s = dos_store::SqliteSpentStore::open(d.join("spent.db")).unwrap();
    finish("store.current_dos_store_sqlite.per_op", &d, 1, &mut || {
        stats::measure(1, n, w, |i| {
            assert_eq!(s.try_spend(&tok(i), exp).unwrap(), Spend::First);
        })
    });
    drop(s);
    // current: dos-store FileSpentStore
    let d = fresh(&base, "cur-file");
    let s = dos_store::FileSpentStore::open(&d).unwrap();
    finish("store.current_dos_store_file.per_op", &d, 1, &mut || {
        stats::measure(1, n, w, |i| {
            assert_eq!(s.try_spend(&tok(i), exp).unwrap(), Spend::First);
        })
    });
    drop(s);

    // SQLite WAL FULL, raw: per-op commit and group commit
    for group in [1usize, GROUP] {
        let d = fresh(&base, &format!("sqlite-{group}"));
        let c = rusqlite::Connection::open(d.join("spent.db")).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE spent(id TEXT PRIMARY KEY, exp INTEGER NOT NULL) WITHOUT ROWID;",
        )
        .unwrap();
        let nn = n / group.max(1) + 1;
        let ww = w / group.max(1) + 1;
        let label = if group == 1 { "per_op".to_string() } else { format!("group{group}") };
        finish(&format!("store.sqlite_wal_full.{label}"), &d.clone(), group, &mut || {
            stats::measure(group, nn, ww, |i| {
                if group > 1 && i % group == 0 {
                    c.execute_batch("BEGIN IMMEDIATE").unwrap();
                }
                let changed = c
                    .execute("INSERT OR IGNORE INTO spent(id, exp) VALUES (?1, ?2)", rusqlite::params![tok(i), exp])
                    .unwrap();
                assert_eq!(changed, 1);
                if group > 1 && i % group == group - 1 {
                    c.execute_batch("COMMIT").unwrap();
                }
            })
        });
        drop(c);
    }

    // redb (Durability::Immediate default): per-op commit and group commit
    use redb::ReadableTable as _;
    const T: redb::TableDefinition<&str, i64> = redb::TableDefinition::new("spent");
    for group in [1usize, GROUP] {
        let d = fresh(&base, &format!("redb-{group}"));
        let db = redb::Database::create(d.join("spent.redb")).unwrap();
        let nn = n / group + 1;
        let ww = w / group + 1;
        let label = if group == 1 { "per_op".to_string() } else { format!("group{group}") };
        let mut txn: Option<redb::WriteTransaction> = None;
        finish(&format!("store.redb.{label}"), &d.clone(), group, &mut || {
            stats::measure(group, nn, ww, |i| {
                if txn.is_none() {
                    txn = Some(db.begin_write().unwrap());
                }
                {
                    let t = txn.as_ref().unwrap();
                    let mut table = t.open_table(T).unwrap();
                    let id = tok(i);
                    assert!(table.get(id.as_str()).unwrap().is_none());
                    table.insert(id.as_str(), exp).unwrap();
                }
                if i % group == group - 1 {
                    txn.take().unwrap().commit().unwrap();
                }
            })
        });
        drop(db);
    }

    // append-only log + in-memory index: fsync (sync_data) per op vs per group
    for group in [1usize, GROUP] {
        let d = fresh(&base, &format!("log-{group}"));
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(d.join("spent.log")).unwrap();
        let mut seen = std::collections::HashSet::new();
        let nn = n / group + 1;
        let ww = w / group + 1;
        let label = if group == 1 { "per_op".to_string() } else { format!("group{group}") };
        finish(&format!("store.append_log.{label}"), &d.clone(), group, &mut || {
            stats::measure(group, nn, ww, |i| {
                let id = tok(i);
                assert!(seen.insert(id.clone()));
                writeln!(f, "{id} {exp}").unwrap();
                if i % group == group - 1 {
                    f.sync_data().unwrap();
                }
            })
        });
    }
}

// ---------- IPC ----------

fn ipc() {
    use std::os::unix::net::UnixStream;
    let msg = serde_json::json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/x","n":1}}});
    let line = format!("{msg}\n");
    let ex = format!(",\"msg_bytes\":{}", line.len());

    // current shape: JSON lines over pipes, parsed and re-serialised on the far side
    for parse in [true, false] {
        let (r1, mut w1) = std::io::pipe().unwrap();
        let (r2, mut w2) = std::io::pipe().unwrap();
        let h = std::thread::spawn(move || {
            let mut rd = BufReader::new(r1);
            let mut buf = String::new();
            loop {
                buf.clear();
                if rd.read_line(&mut buf).unwrap_or(0) == 0 {
                    break;
                }
                if parse {
                    let v: serde_json::Value = serde_json::from_str(&buf).unwrap();
                    let _ = writeln!(w2, "{v}");
                } else {
                    let _ = w2.write_all(buf.as_bytes());
                }
            }
        });
        let mut rd = BufReader::new(r2);
        let mut buf = String::new();
        let name = if parse { "ipc.pipe_jsonlines_parse_both.rtt" } else { "ipc.pipe_lines_raw.rtt" };
        std_row(name, 1, &ex, |_| {
            w1.write_all(line.as_bytes()).unwrap();
            buf.clear();
            rd.read_line(&mut buf).unwrap();
            if parse {
                black_box(serde_json::from_str::<serde_json::Value>(&buf).unwrap());
            }
        });
        drop(w1);
        h.join().unwrap();
    }

    // candidate: unix socket, 4-byte little-endian length + payload
    for parse in [false, true] {
        let (mut a, b) = UnixStream::pair().unwrap();
        let h = std::thread::spawn(move || {
            let mut b = b;
            let mut len = [0u8; 4];
            let mut buf = Vec::new();
            while b.read_exact(&mut len).is_ok() {
                let n = u32::from_le_bytes(len) as usize;
                buf.resize(n, 0);
                b.read_exact(&mut buf).unwrap();
                if parse {
                    let v: serde_json::Value = serde_json::from_slice(&buf).unwrap();
                    let out = serde_json::to_vec(&v).unwrap();
                    let mut frame = (out.len() as u32).to_le_bytes().to_vec();
                    frame.extend_from_slice(&out);
                    b.write_all(&frame).unwrap();
                } else {
                    let mut frame = len.to_vec();
                    frame.extend_from_slice(&buf);
                    b.write_all(&frame).unwrap();
                }
            }
        });
        let payload = msg.to_string().into_bytes();
        let mut frame = (payload.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(&payload);
        let mut len = [0u8; 4];
        let mut buf = Vec::new();
        let name = if parse { "ipc.unix_frame_json_parse_both.rtt" } else { "ipc.unix_frame_raw.rtt" };
        std_row(name, 1, &format!(",\"msg_bytes\":{}", frame.len()), |_| {
            a.write_all(&frame).unwrap();
            a.read_exact(&mut len).unwrap();
            buf.resize(u32::from_le_bytes(len) as usize, 0);
            a.read_exact(&mut buf).unwrap();
            if parse {
                black_box(serde_json::from_slice::<serde_json::Value>(&buf).unwrap());
            }
        });
        drop(a);
        h.join().unwrap();
    }
}

fn main() {
    let only = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    let on = |s: &str| only == "all" || only.split(',').any(|x| x == s);
    if on("encoding") {
        encoding("action190", ACTION);
        encoding("doc4k", &big_doc());
    }
    if on("hash") {
        hashing();
    }
    if on("ed25519") {
        ed25519();
    }
    if on("ipc") {
        ipc();
    }
    if on("store") {
        stores();
    }
}
