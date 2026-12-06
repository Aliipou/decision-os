//! Signed connector manifests (`design/broker.md` 3.1, 4): only an exact, owner-signed,
//! well-formed manifest is accepted; everything else refuses the whole manifest.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::type_complexity
)]

mod common;

use common::*;
use dos_broker::{EffectKind, Grant, ResourceType, verify_manifest};
use dos_core::sign::{Domain, SigningKey};
use serde_json::{Value, json};

fn owner_vk() -> dos_core::sign::VerifyingKey {
    owner().verifying_key()
}

fn valid() -> Value {
    fs_manifest(&data_root())
}

fn data_root() -> std::path::PathBuf {
    std::env::temp_dir().join("dos-broker-data")
}

fn refused(bytes: &[u8]) -> String {
    match verify_manifest(bytes, &owner_vk()) {
        Ok(m) => panic!("accepted: {m:?}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn a_valid_signed_manifest_is_accepted_with_typed_tools() {
    let m = verify_manifest(&seal(&valid(), &owner()), &owner_vk()).unwrap();
    assert_eq!(m.connector, "files");
    assert_eq!(m.server, "files");
    assert_eq!(m.owner, "ali");
    match &m.grant {
        Grant::Fs(g) => {
            assert_eq!(g.root, data_root());
            assert_eq!(g.max_bytes, 1024);
        }
        g => panic!("{g:?}"),
    }
    let w = &m.tools["write_file"];
    assert_eq!(w.effect, EffectKind::FsWrite);
    assert_eq!(w.effect.as_str(), "fs.write");
    assert_eq!(w.resource_type, ResourceType::File);
    assert_eq!(w.resource_arg, "path");
    assert_eq!(w.content_arg.as_deref(), Some("content"));
    assert_eq!(w.owner, "ali");
    assert_eq!(m.tools["list_dir"].resource_type, ResourceType::Directory);
    let h = verify_manifest(
        &seal(&http_manifest("api.example.com", 80, false), &owner()),
        &owner_vk(),
    )
    .unwrap();
    assert_eq!(h.tools["post"].effect, EffectKind::HttpPost);
    assert!(matches!(h.grant, Grant::Http(_)));
}

#[test]
fn signature_checks_refuse() {
    let sealed = seal(&valid(), &owner());
    // Signed by someone else.
    let other = SigningKey::from_bytes(&OTHER_SECRET);
    let e = refused(&seal(&valid(), &other));
    assert!(e.contains("kid") || e.contains("signature"), "{e}");

    // Right key, but the signature was made in the decision domain.
    let mut env: Value = serde_json::from_slice(&sealed).unwrap();
    let jcs = dos_core::canon::canonicalize(env["manifest"].to_string().as_bytes()).unwrap();
    env["sig"] = json!(owner().sign(Domain::Decision, &jcs).to_hex());
    assert!(refused(env.to_string().as_bytes()).contains("signature"));

    // Any edit after signing.
    let mut env: Value = serde_json::from_slice(&sealed).unwrap();
    env["manifest"]["grant"]["root"] = json!("/");
    assert!(refused(env.to_string().as_bytes()).contains("signature"));
    let mut env: Value = serde_json::from_slice(&sealed).unwrap();
    env["manifest"]["tools"]["read_file"]["effect"] = json!("fs.write");
    assert!(refused(env.to_string().as_bytes()).contains("signature"));

    // kid of another key with the owner's signature.
    let mut env: Value = serde_json::from_slice(&sealed).unwrap();
    env["kid"] = json!(other.kid().to_hex());
    assert!(refused(env.to_string().as_bytes()).contains("kid"));

    // Malformed signature hex, missing fields, extra envelope field.
    for (k, v) in [("sig", json!("zz")), ("sig", json!(1)), ("kid", json!(""))] {
        let mut env: Value = serde_json::from_slice(&sealed).unwrap();
        env[k] = v;
        refused(env.to_string().as_bytes());
    }
    for k in ["sig", "kid", "manifest"] {
        let mut env: Value = serde_json::from_slice(&sealed).unwrap();
        env.as_object_mut().unwrap().remove(k);
        refused(env.to_string().as_bytes());
    }
    let mut env: Value = serde_json::from_slice(&sealed).unwrap();
    env["extra"] = json!(1);
    refused(env.to_string().as_bytes());
}

#[test]
fn duplicate_keys_bom_and_non_json_refuse() {
    let sealed = String::from_utf8(seal(&valid(), &owner())).unwrap();
    // A duplicate "kid" in the envelope (serde_json would keep the last one).
    let dup = sealed.replacen("{", "{\"kid\":\"00\",", 1);
    assert!(refused(dup.as_bytes()).contains("duplicate"));
    // A duplicate key inside the signed manifest.
    let dup2 = sealed.replacen("\"v\":1", "\"v\":1,\"v\":1", 1);
    assert!(refused(dup2.as_bytes()).contains("duplicate"));
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(sealed.as_bytes());
    refused(&bom);
    refused(b"");
    refused(b"not json");
    refused(b"[]");
}

/// Mutations of a valid manifest that must each refuse, even when correctly signed.
#[test]
fn malformed_manifests_refuse_even_when_signed() {
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        ("v2", Box::new(|m| m["v"] = json!(2))),
        ("v string", Box::new(|m| m["v"] = json!("1"))),
        ("unknown top field", Box::new(|m| m["extra"] = json!(true))),
        ("no tools", Box::new(|m| m["tools"] = json!({}))),
        (
            "no server",
            Box::new(|m| {
                m.as_object_mut().unwrap().remove("server");
            }),
        ),
        ("empty connector", Box::new(|m| m["connector"] = json!(""))),
        ("empty owner", Box::new(|m| m["owner"] = json!(""))),
        (
            "unknown effect",
            Box::new(|m| m["tools"]["read_file"]["effect"] = json!("fs.exec")),
        ),
        (
            "effect case",
            Box::new(|m| m["tools"]["read_file"]["effect"] = json!("FS.READ")),
        ),
        (
            "http effect under fs grant",
            Box::new(|m| m["tools"]["read_file"]["effect"] = json!("http.get")),
        ),
        (
            "url resource under fs grant",
            Box::new(|m| m["tools"]["read_file"]["resource_type"] = json!("url")),
        ),
        (
            "unknown resource type",
            Box::new(|m| m["tools"]["read_file"]["resource_type"] = json!("socket")),
        ),
        (
            "write a directory",
            Box::new(|m| m["tools"]["write_file"]["resource_type"] = json!("directory")),
        ),
        (
            "delete a directory",
            Box::new(|m| m["tools"]["delete_file"]["resource_type"] = json!("directory")),
        ),
        (
            "write without content_arg",
            Box::new(|m| {
                m["tools"]["write_file"]
                    .as_object_mut()
                    .unwrap()
                    .remove("content_arg");
            }),
        ),
        (
            "content_arg on a read",
            Box::new(|m| m["tools"]["read_file"]["content_arg"] = json!("c")),
        ),
        (
            "unknown tool field",
            Box::new(|m| m["tools"]["read_file"]["follow_links"] = json!(true)),
        ),
        (
            "no tool owner",
            Box::new(|m| {
                m["tools"]["read_file"]
                    .as_object_mut()
                    .unwrap()
                    .remove("owner");
            }),
        ),
        (
            "empty resource_arg",
            Box::new(|m| m["tools"]["read_file"]["resource_arg"] = json!("")),
        ),
        (
            "unknown grant kind",
            Box::new(|m| m["grant"]["kind"] = json!("shell")),
        ),
        (
            "relative root",
            Box::new(|m| m["grant"]["root"] = json!("data")),
        ),
        ("empty root", Box::new(|m| m["grant"]["root"] = json!(""))),
        (
            "unknown grant field",
            Box::new(|m| m["grant"]["follow_links"] = json!(true)),
        ),
        (
            "max_bytes fraction",
            Box::new(|m| m["grant"]["max_bytes"] = json!(1.5)),
        ),
        (
            "max_bytes negative",
            Box::new(|m| m["grant"]["max_bytes"] = json!(-1)),
        ),
        (
            "max_bytes zero",
            Box::new(|m| m["grant"]["max_bytes"] = json!(0)),
        ),
        (
            "tool not an object",
            Box::new(|m| m["tools"]["read_file"] = json!("fs.read")),
        ),
    ];
    for (name, mutate) in cases {
        let mut m = valid();
        mutate(&mut m);
        let r = verify_manifest(&seal(&m, &owner()), &owner_vk());
        assert!(r.is_err(), "{name}: accepted {r:?}");
    }
}

#[test]
fn malformed_http_grants_refuse() {
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        ("no hosts", Box::new(|m| m["grant"]["hosts"] = json!([]))),
        (
            "port 0",
            Box::new(|m| m["grant"]["hosts"][0]["port"] = json!(0)),
        ),
        (
            "port too big",
            Box::new(|m| m["grant"]["hosts"][0]["port"] = json!(65536)),
        ),
        (
            "empty host",
            Box::new(|m| m["grant"]["hosts"][0]["host"] = json!("")),
        ),
        (
            "host with path",
            Box::new(|m| m["grant"]["hosts"][0]["host"] = json!("a.com/x")),
        ),
        (
            "host with port",
            Box::new(|m| m["grant"]["hosts"][0]["host"] = json!("a.com:80")),
        ),
        (
            "bare star",
            Box::new(|m| m["grant"]["hosts"][0]["host"] = json!("*")),
        ),
        (
            "star in the middle",
            Box::new(|m| m["grant"]["hosts"][0]["host"] = json!("a.*.com")),
        ),
        (
            "star suffix",
            Box::new(|m| m["grant"]["hosts"][0]["host"] = json!("*com")),
        ),
        (
            "allow_loopback not bool",
            Box::new(|m| m["grant"]["allow_loopback"] = json!(1)),
        ),
        (
            "no timeout",
            Box::new(|m| {
                m["grant"].as_object_mut().unwrap().remove("timeout_ms");
            }),
        ),
        (
            "fs effect under http",
            Box::new(|m| m["tools"]["fetch"]["effect"] = json!("fs.read")),
        ),
        (
            "file resource under http",
            Box::new(|m| m["tools"]["fetch"]["resource_type"] = json!("file")),
        ),
        (
            "body_arg on a get",
            Box::new(|m| m["tools"]["fetch"]["body_arg"] = json!("b")),
        ),
        (
            "unknown host field",
            Box::new(|m| m["grant"]["hosts"][0]["scheme"] = json!("https")),
        ),
    ];
    for (name, mutate) in cases {
        let mut m = http_manifest("api.example.com", 80, false);
        mutate(&mut m);
        let r = verify_manifest(&seal(&m, &owner()), &owner_vk());
        assert!(r.is_err(), "{name}: accepted {r:?}");
    }
    // Exact origins only: no wildcard of any shape (task scope, status/broker.md).
    for h in ["*.example.com", "*.*.example.com", "a*.example.com"] {
        let m = http_manifest(h, 80, false);
        assert!(
            verify_manifest(&seal(&m, &owner()), &owner_vk()).is_err(),
            "{h}"
        );
    }
    // Upper-case host names are the same origin, stored lower-case.
    let m = verify_manifest(
        &seal(&http_manifest("API.Example.com", 80, false), &owner()),
        &owner_vk(),
    )
    .unwrap();
    match &m.grant {
        Grant::Http(g) => assert_eq!(g.hosts[0].host, "api.example.com"),
        g => panic!("{g:?}"),
    }
}

#[test]
fn seal_refuses_input_that_is_not_strict_json() {
    assert!(dos_broker::seal_manifest(b"{\"a\":1,\"a\":2}", &owner()).is_err());
    assert!(dos_broker::seal_manifest(b"{", &owner()).is_err());
}
