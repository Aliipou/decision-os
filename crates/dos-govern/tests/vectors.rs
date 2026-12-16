//! Handshake vectors: `tests/vectors/handshake/*.json`, each
//! `{description, constitution, max_skew, now, seen: [hello...], mine, peer, expect}` where
//! `expect` is `"ok"` (then `transcript` is the shared transcript, and the peer computing it
//! from its side gets the same) or a refusal code. `seen` hellos are accepted first (with fresh
//! own hellos), so replay can be expressed. Regenerate with
//! `DOS_GEN_VECTORS=1 cargo test -p dos-govern --test vectors -- --ignored`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use dos_core::canon::Value;
use dos_core::sign::{hex_decode_array, hex_encode};
use dos_govern::federation::handshake::{Hello, Party, SignedHello};
use dos_govern::json::{self, num, obj, s};
use dos_govern::sig::Signer;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
        .join("handshake")
}

const C: [u8; 32] = [0x4d; 32];

fn hello(k: u8, c: [u8; 32], nonce: u8, time: i64) -> SignedHello {
    let key = Signer::from_secret(&[k; 32]);
    Hello {
        party: key.public(),
        constitution: c,
        scope: 1,
        floor: [0; 32],
        nonce: [nonce; 32],
        time,
    }
    .sign(&key)
    .unwrap()
}

fn hv(h: &SignedHello) -> Value {
    json::parse(&h.to_json().unwrap()).unwrap()
}

fn run(v: &Value) -> (String, Option<[u8; 32]>) {
    let o = json::object(
        v,
        &[
            "constitution",
            "description",
            "expect",
            "max_skew",
            "mine",
            "now",
            "peer",
            "seen",
        ],
        &["transcript"],
        "vector",
    )
    .unwrap();
    let c = o.hex32("constitution", "c").unwrap();
    let mut p = Party::new(c, o.i64("max_skew", "s").unwrap());
    let now = o.i64("now", "n").unwrap();
    let parse = |x: &Value| SignedHello::from_json(&json::jcs(x).unwrap());
    let mine = parse(o.req("mine", "m").unwrap()).unwrap();
    for (i, h) in o.arr("seen", "seen").unwrap().iter().enumerate() {
        let own = hello(200, mine.hello.constitution, 100 + i as u8, now);
        p.accept(&own, &parse(h).unwrap(), now).unwrap();
    }
    let peer = match parse(o.req("peer", "p").unwrap()) {
        Ok(x) => x,
        Err(e) => return (e.code().to_owned(), None),
    };
    match p.accept(&mine, &peer, now) {
        Ok(t) => {
            // the other side computes the same transcript
            let mut q = Party::new(c, o.i64("max_skew", "s").unwrap());
            assert_eq!(q.accept(&peer, &mine, now).unwrap(), t);
            ("ok".to_owned(), Some(t))
        }
        Err(e) => (e.code().to_owned(), None),
    }
}

fn vectors() -> Vec<(&'static str, Value)> {
    let base = |desc: &str, mine: &SignedHello, peer: Value, seen: Vec<Value>, now: i64| {
        obj(vec![
            ("constitution", s(&hex_encode(&C))),
            ("description", s(desc)),
            ("expect", s("")),
            ("max_skew", num(30)),
            ("mine", hv(mine)),
            ("now", num(now)),
            ("peer", peer),
            ("seen", Value::Array(seen)),
        ])
    };
    let mine = hello(1, C, 1, 1000);
    let mut forged = hello(2, C, 2, 1000);
    forged.hello.scope = 9;
    let mut bad_format = hv(&hello(2, C, 2, 1000));
    if let Value::Object(f) = &mut bad_format
        && let Some((_, Value::Object(h))) = f.iter_mut().find(|(k, _)| k == "hello")
    {
        for (k, v) in h.iter_mut() {
            if k == "format" {
                *v = s("dos-hello/v2");
            }
        }
    }
    vec![
        (
            "01-same-constitution",
            base(
                "equal constitution hashes: proceed",
                &mine,
                hv(&hello(2, C, 2, 1000)),
                vec![],
                1000,
            ),
        ),
        (
            "02-constitution-mismatch",
            base(
                "peer on another constitution: refuse, no negotiation",
                &mine,
                hv(&hello(2, [0x4e; 32], 2, 1000)),
                vec![],
                1000,
            ),
        ),
        (
            "03-own-hello-other-constitution",
            base(
                "our own hello names another constitution: refuse",
                &hello(1, [0x4e; 32], 1, 1000),
                hv(&hello(2, C, 2, 1000)),
                vec![],
                1000,
            ),
        ),
        (
            "04-bad-signature",
            base(
                "peer hello altered after signing",
                &mine,
                hv(&forged),
                vec![],
                1000,
            ),
        ),
        (
            "05-self",
            base(
                "handshake with ourselves",
                &mine,
                hv(&hello(1, C, 3, 1000)),
                vec![],
                1000,
            ),
        ),
        (
            "06-stale",
            base(
                "peer hello older than max_skew",
                &mine,
                hv(&hello(2, C, 2, 900)),
                vec![],
                1000,
            ),
        ),
        (
            "07-future",
            base(
                "peer hello further ahead than max_skew",
                &mine,
                hv(&hello(2, C, 2, 1100)),
                vec![],
                1000,
            ),
        ),
        (
            "08-replay",
            base(
                "peer nonce already accepted",
                &mine,
                hv(&hello(2, C, 2, 1000)),
                vec![hv(&hello(2, C, 2, 1000))],
                1000,
            ),
        ),
        (
            "09-echo-nonce",
            base(
                "peer echoes our nonce",
                &mine,
                hv(&hello(2, C, 1, 1000)),
                vec![],
                1000,
            ),
        ),
        (
            "10-wrong-format",
            base(
                "unknown hello format version",
                &mine,
                bad_format,
                vec![],
                1000,
            ),
        ),
    ]
}

#[test]
#[ignore = "writes vectors; set DOS_GEN_VECTORS=1"]
fn generate() {
    assert_eq!(std::env::var("DOS_GEN_VECTORS").as_deref(), Ok("1"));
    std::fs::create_dir_all(dir()).unwrap();
    for (name, mut v) in vectors() {
        let (code, t) = run(&v);
        if let Value::Object(f) = &mut v {
            for (k, x) in f.iter_mut() {
                if k == "expect" {
                    *x = s(&code);
                }
            }
            if let Some(t) = t {
                f.push(("transcript".to_owned(), s(&hex_encode(&t))));
            }
        }
        let mut bytes = json::jcs(&v).unwrap();
        bytes.push(b'\n');
        std::fs::write(dir().join(format!("{name}.json")), bytes).unwrap();
    }
}

#[test]
fn handshake_vectors() {
    let expected: &[(&str, &str)] = &[
        ("01-same-constitution", "ok"),
        ("02-constitution-mismatch", "constitution_mismatch"),
        ("03-own-hello-other-constitution", "constitution_mismatch"),
        ("04-bad-signature", "bad_signature"),
        ("05-self", "self_handshake"),
        ("06-stale", "stale"),
        ("07-future", "stale"),
        ("08-replay", "replay"),
        ("09-echo-nonce", "replay"),
        ("10-wrong-format", "wrong_format"),
    ];
    let mut n = 0;
    for (name, want) in expected {
        let bytes = std::fs::read(dir().join(format!("{name}.json")))
            .unwrap_or_else(|_| panic!("missing vector {name}"));
        let v = json::parse(bytes.strip_suffix(b"\n").unwrap_or(&bytes)).unwrap();
        let o = json::object(
            &v,
            &[
                "constitution",
                "description",
                "expect",
                "max_skew",
                "mine",
                "now",
                "peer",
                "seen",
            ],
            &["transcript"],
            "vector",
        )
        .unwrap();
        assert_eq!(
            o.str("expect", "e").unwrap(),
            *want,
            "{name}: file expectation"
        );
        let (got, t) = run(&v);
        assert_eq!(got, *want, "{name}");
        if let Some(t) = t {
            assert_eq!(
                hex_decode_array::<32>(o.str("transcript", "t").unwrap()).unwrap(),
                t,
                "{name}: transcript"
            );
        }
        n += 1;
    }
    assert_eq!(
        std::fs::read_dir(dir()).unwrap().count(),
        n,
        "every vector file is listed"
    );
}
