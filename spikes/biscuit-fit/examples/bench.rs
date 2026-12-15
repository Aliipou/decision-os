//! Time verification of a 5-block token (authority + 4 attenuation blocks).
//! Run: cargo run --release --example bench

use std::time::Instant;

use biscuit_auth::{Biscuit, KeyPair};
use biscuit_fit::model::*;

fn main() {
    let root = KeyPair::new();
    let grants: &[(&str, &str)] = &[("files:/alice/", "read"), ("files:/alice/", "write")];
    let actors: &[&str] = &["agent-1"];
    let nb = 1_796_000_000u64;
    let g = RootGrant {
        owner: "alice",
        grants,
        not_before: nb,
        expires: nb + 86_400,
        remaining: 8,
        epoch: 1,
        actors,
    };
    let mut t = issue_root(&root, &g).unwrap();
    for _ in 0..4 {
        t = attenuate(
            &t,
            &Narrow {
                prefix: Some("files:/alice/docs/"),
                rights: Some(&["read"]),
                expires: Some(nb + 3_600),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(t.block_count(), 5);
    let bytes = t.to_vec().unwrap();
    let anchor = Anchor {
        key: root.public(),
        domain: vec!["files:/alice/".to_string()],
        kind: OwnerKind::Human,
    };
    let req = Request {
        actor: "agent-1",
        resource: "files:/alice/docs/a",
        right: "read",
        now: nb + 100,
        fingerprint: "00",
    };
    let trusted = Trusted::default();
    assert!(decide(&bytes, &anchor, &req, &trusted).is_ok());

    let n = 2_000u32;
    for _ in 0..200 {
        let _ = Biscuit::from(&bytes, root.public()).unwrap();
    }
    let s = Instant::now();
    for _ in 0..n {
        let _ = Biscuit::from(&bytes, root.public()).unwrap();
    }
    let parse = s.elapsed() / n;
    let s = Instant::now();
    for _ in 0..n {
        decide(&bytes, &anchor, &req, &trusted).unwrap();
    }
    let full = s.elapsed() / n;
    println!(
        "5-block token, {} bytes: signature verify (Biscuit::from) {:?}/op; full decide (verify + Datalog authorize) {:?}/op; n={}",
        bytes.len(),
        parse,
        full,
        n
    );
}
