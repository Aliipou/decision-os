//! Workstream D (design/nosuper.md, J5-23): two agents exchanging data through a side effect
//! (a file, an exact HTTP origin, a locator-free tool) are refused unless the owner authorised
//! the channel; an authorised crossing is reported for the audit log.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use dos_core::canon::{Value, parse_strict};
use dos_core::sign::{Domain, SigningKey};
use dos_kernel::isolation::{
    Access, ChannelGrant, FlowGuard, FlowRefusal, GrantError, MemoryFlowLedger, OwnerChannels,
    channel_grant_bytes, objects_of,
};

const NOW: i64 = 1_000;

fn v(s: &str) -> Value {
    parse_strict(s.as_bytes()).unwrap()
}

fn owner() -> SigningKey {
    SigningKey::from_bytes(&[81; 32])
}

#[test]
fn file_written_by_one_agent_cannot_be_read_by_another() {
    let g = FlowGuard::new(MemoryFlowLedger::default(), None);
    let w = objects_of("fs", &v(r#"{"path":"/tmp/drop","content":"secret"}"#));
    assert_eq!(w, vec!["fs:/tmp/drop".to_string()]);
    assert_eq!(g.check("agent:a", Access::Write, &w, NOW), Ok(vec![]));
    // The writer reads its own object.
    assert_eq!(g.check("agent:a", Access::Read, &w, NOW), Ok(vec![]));
    let r = objects_of("fs", &v(r#"{"path":"/tmp/drop"}"#));
    assert!(matches!(
        g.check("agent:b", Access::Read, &r, NOW),
        Err(FlowRefusal::CovertChannel { ref writer, .. }) if writer == "agent:a"
    ));
    // An unclassified tool counts as a read too.
    assert!(g.check("agent:b", Access::ReadWrite, &r, NOW).is_err());
    // Unrelated objects are free.
    let other = objects_of("fs", &v(r#"{"path":"/tmp/other"}"#));
    assert!(g.check("agent:b", Access::Read, &other, NOW).is_ok());
}

#[test]
fn exact_http_origin_and_locator_free_media_are_objects() {
    let g = FlowGuard::new(MemoryFlowLedger::default(), None);
    let post = objects_of(
        "http",
        &v(r#"{"url":"https://paste.example/x1","body":"hi"}"#),
    );
    g.check("agent:a", Access::Write, &post, NOW).unwrap();
    let get = objects_of("http", &v(r#"{"url":"https://paste.example/x1"}"#));
    assert!(g.check("agent:b", Access::Read, &get, NOW).is_err());
    // A clipboard-like tool with no locator: the server-wide medium.
    let set = objects_of("clip", &v(r#"{"text":"hi"}"#));
    assert_eq!(set, vec!["clip:".to_string()]);
    g.check("agent:a", Access::Write, &set, NOW).unwrap();
    assert!(
        g.check("agent:b", Access::Read, &objects_of("clip", &v("{}")), NOW)
            .is_err()
    );
}

#[test]
fn owner_authorised_channel_is_allowed_and_reported() {
    let ch = OwnerChannels::new(&owner().verifying_key().to_bytes()).unwrap();
    let grant = ChannelGrant {
        from: "agent:a".into(),
        to: "agent:b".into(),
        object_prefix: "fs:/shared/".into(),
        expires_at_ms: 2_000,
    };
    let b = channel_grant_bytes(&owner().kid().to_hex(), &grant).unwrap();
    // The operator cannot add a grant.
    let op = SigningKey::from_bytes(&[82; 32]);
    let bad = op.sign(Domain::Consent, &b).to_hex();
    assert_eq!(ch.add(&b, &bad), Err(GrantError::BadSignature));
    let b_op = channel_grant_bytes(&op.kid().to_hex(), &grant).unwrap();
    assert_eq!(
        ch.add(&b_op, &op.sign(Domain::Consent, &b_op).to_hex()),
        Err(GrantError::NotOwner)
    );
    ch.add(&b, &owner().sign(Domain::Consent, &b).to_hex())
        .unwrap();
    let g = FlowGuard::new(MemoryFlowLedger::default(), Some(ch));
    let o = objects_of("fs", &v(r#"{"path":"/shared/report"}"#));
    g.check("agent:a", Access::Write, &o, NOW).unwrap();
    let c = g.check("agent:b", Access::Read, &o, NOW).unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!(
        (c[0].from.as_str(), c[0].to.as_str()),
        ("agent:a", "agent:b")
    );
    // Not the reverse direction, not outside the prefix, not after expiry.
    g.check("agent:b", Access::Write, &o, NOW).unwrap();
    assert!(g.check("agent:a", Access::Read, &o, NOW).is_err());
    let x = objects_of("fs", &v(r#"{"path":"/private"}"#));
    g.check("agent:a", Access::Write, &x, NOW).unwrap();
    assert!(g.check("agent:b", Access::Read, &x, NOW).is_err());
    g.check("agent:a", Access::Write, &o, NOW).unwrap();
    assert!(g.check("agent:b", Access::Read, &o, 2_000).is_err());
}

#[test]
fn a_refused_call_records_nothing() {
    let g = FlowGuard::new(MemoryFlowLedger::default(), None);
    let a = objects_of("fs", &v(r#"{"path":"/a"}"#));
    let both = objects_of("fs", &v(r#"{"path":"/a","source":"/b"}"#));
    g.check("agent:a", Access::Write, &a, NOW).unwrap();
    // agent:b's read-write of /a and /b is refused (it would read /a) ...
    assert!(g.check("agent:b", Access::ReadWrite, &both, NOW).is_err());
    // ... so it did not become the writer of /b either.
    let b = objects_of("fs", &v(r#"{"path":"/b"}"#));
    assert!(g.check("agent:c", Access::Read, &b, NOW).is_ok());
}
