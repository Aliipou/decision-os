//! Decoder properties: total (no panic on any bytes), canonical (every accepted frame is the
//! encoding of its value, so a non-canonical spelling is refused), round trip, bounds.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_keyd_proto::*;
use proptest::prelude::*;

fn call(tool: &str, args: &str, consent: Option<CellConsent>) -> Request {
    Request::ToolCall {
        tool: tool.into(),
        args_jcs: args.as_bytes().to_vec(),
        consent,
    }
}

fn arb_tool() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_.-]{1,128}"
}

fn arb_args() -> impl Strategy<Value = Vec<u8>> {
    // Objects of short string/int members, canonicalized by dos-core.
    proptest::collection::btree_map(
        "[a-z]{1,6}",
        prop_oneof![
            any::<i32>().prop_map(|i| i.to_string()),
            "[ -~&&[^\"\\\\]]{0,12}".prop_map(|s| format!("\"{s}\"")),
            Just("true".to_string()),
            Just("null".to_string()),
        ],
        0..6,
    )
    .prop_map(|m| {
        let body: Vec<String> = m.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        let raw = format!("{{{}}}", body.join(","));
        let v = dos_core::canon::parse_strict(raw.as_bytes()).unwrap();
        dos_core::canon::to_jcs(&v).unwrap()
    })
}

fn arb_consent() -> impl Strategy<Value = Option<CellConsent>> {
    proptest::option::of(
        (
            "[a-z0-9_-][a-z0-9_.-]{0,63}",
            any::<u64>(),
            any::<u64>(),
            proptest::collection::vec(proptest::array::uniform32(any::<u8>()), 1..=8),
        )
            .prop_map(|(thing, seq, exp, halves)| CellConsent {
                thing,
                seq,
                exp,
                sigs: halves
                    .into_iter()
                    .map(|h| {
                        let mut s = [0u8; 64];
                        s[..32].copy_from_slice(&h);
                        s[32..].copy_from_slice(&h);
                        s
                    })
                    .collect(),
            }),
    )
}

fn arb_request() -> impl Strategy<Value = Request> {
    prop_oneof![
        Just(Request::ListTools),
        arb_args().prop_map(|permit_jcs| Request::Execute { permit_jcs }),
        (any::<[u8; 16]>(), any::<u64>()).prop_map(|(token, expires_at_ms)| Request::Spend {
            token,
            expires_at_ms
        }),
        (arb_tool(), arb_args(), arb_consent()).prop_map(|(tool, args_jcs, consent)| {
            Request::ToolCall {
                tool,
                args_jcs,
                consent,
            }
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn round_trip(r in arb_request()) {
        let f = encode_request(&r).unwrap();
        prop_assert_eq!(decode_request(&f).unwrap(), r);
    }

    #[test]
    fn random_bytes_never_panic_and_accepted_means_canonical(
        b in proptest::collection::vec(any::<u8>(), 0..600)
    ) {
        if let Ok(r) = decode_request(&b) {
            prop_assert_eq!(encode_request(&r).unwrap(), b.clone());
        }
        if let Ok(r) = decode_response(&b) {
            prop_assert_eq!(encode_response(&r).unwrap(), b);
        }
    }

    /// Valid header, random body: the realistic attack surface.
    #[test]
    fn random_bodies_after_a_valid_header(
        kind in 0u8..4,
        body in proptest::collection::vec(any::<u8>(), 0..400)
    ) {
        let mut f = Vec::from(REQUEST_MAGIC);
        f.push(VERSION);
        f.push(kind);
        f.extend_from_slice(&(body.len() as u32).to_be_bytes());
        f.extend_from_slice(&body);
        if let Ok(r) = decode_request(&f) {
            prop_assert_eq!(encode_request(&r).unwrap(), f);
        }
    }

    /// Any single edit of a valid frame is refused or is itself canonical for another value.
    #[test]
    fn every_edit_is_refused_or_canonical(
        r in arb_request(),
        pos in any::<prop::sample::Index>(),
        byte in any::<u8>(),
        op in 0u8..4
    ) {
        let f = encode_request(&r).unwrap();
        let mut g = f.clone();
        let i = pos.index(g.len());
        match op {
            0 => g[i] ^= byte | 1,
            1 => { g.insert(i, byte); }
            2 => { g.remove(i); }
            _ => g.truncate(i),
        }
        prop_assert_ne!(&g, &f);
        if let Ok(r2) = decode_request(&g) {
            prop_assert_eq!(encode_request(&r2).unwrap(), g);
            prop_assert_ne!(r2, r);
        }
    }

    #[test]
    fn response_round_trip(code in "[a-z0-9_]{1,64}", msg in "[ -~]{0,200}", st in 1u8..5) {
        let status = match st { 1 => Status::Denied, 2 => Status::Deferred, 3 => Status::Indeterminate, _ => Status::BadRequest };
        let r = Response::Refused { status, code, message: msg };
        let f = encode_response(&r).unwrap();
        prop_assert_eq!(decode_response(&f).unwrap(), r);
    }
}

#[test]
fn non_canonical_arguments_are_refused() {
    for args in [
        r#"{"b":1,"a":2}"#,  // member order
        r#"{ "a":1}"#,       // whitespace
        r#"{"a":1.0}"#,      // number spelling
        r#"{"a":"\u0041"}"#, // escape spelling
        r#"{"a":1,"a":2}"#,  // duplicate key
        r#"[1]"#,            // not an object
        r#""x""#,            // not an object
        "{\"a\":1}\n",       // trailing byte
        "\u{feff}{}",        // BOM
    ] {
        let mut f = Vec::from(REQUEST_MAGIC);
        f.push(VERSION);
        f.push(KIND_TOOL_CALL);
        let mut body = vec![4];
        body.extend_from_slice(b"read");
        body.extend_from_slice(&(args.len() as u32).to_be_bytes());
        body.extend_from_slice(args.as_bytes());
        body.push(0);
        f.extend_from_slice(&(body.len() as u32).to_be_bytes());
        f.extend_from_slice(&body);
        assert_eq!(decode_request(&f), Err(DecodeError::BadArgs), "{args}");
        assert!(encode_request(&call("read", args, None)).is_err(), "{args}");
    }
    assert!(
        decode_request(&encode_request(&call("read", r#"{"a":2,"b":1}"#, None)).unwrap()).is_ok()
    );
}

#[test]
fn header_refusals() {
    let good = encode_request(&Request::ListTools).unwrap();
    assert_eq!(decode_request(&good), Ok(Request::ListTools));
    let mut m = good.clone();
    m[0] = b'X';
    assert_eq!(decode_request(&m), Err(DecodeError::BadMagic));
    let mut v = good.clone();
    v[4] = 2;
    assert_eq!(decode_request(&v), Err(DecodeError::BadVersion));
    let mut k = good.clone();
    k[5] = 9;
    assert_eq!(decode_request(&k), Err(DecodeError::BadKind));
    let mut big = good.clone();
    big[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(decode_request(&big), Err(DecodeError::TooLong));
    let h: [u8; HEADER_LEN] = big[..10].try_into().unwrap();
    assert_eq!(request_body_len(&h), Err(DecodeError::TooLong));
    let mut extra = good.clone();
    extra.push(0);
    assert_eq!(decode_request(&extra), Err(DecodeError::LengthMismatch));
    for n in 0..HEADER_LEN {
        assert!(decode_request(&good[..n]).is_err());
    }
}

#[test]
fn field_bounds() {
    assert!(encode_request(&call(&"a".repeat(128), "{}", None)).is_ok());
    assert!(encode_request(&call(&"a".repeat(129), "{}", None)).is_err());
    assert!(encode_request(&call("", "{}", None)).is_err());
    assert!(encode_request(&call("a b", "{}", None)).is_err());
    assert!(encode_request(&call("rm;ls", "{}", None)).is_err());
    let big = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_ARGS));
    assert!(encode_request(&call("t", &big, None)).is_err());
    let c = |thing: &str, n: usize| {
        Some(CellConsent {
            thing: thing.into(),
            seq: 0,
            exp: 1,
            sigs: vec![[7u8; 64]; n],
        })
    };
    assert!(encode_request(&call("t", "{}", c("report.pdf", 1))).is_ok());
    assert!(encode_request(&call("t", "{}", c("report.pdf", 8))).is_ok());
    assert!(encode_request(&call("t", "{}", c("report.pdf", 9))).is_err());
    assert!(encode_request(&call("t", "{}", c("report.pdf", 0))).is_err());
    assert!(encode_request(&call("t", "{}", c(".hidden", 1))).is_err());
    assert!(encode_request(&call("t", "{}", c("../etc", 1))).is_err());
    assert!(encode_request(&call("t", "{}", c("Upper", 1))).is_err());
}

#[test]
fn refusal_sanitises() {
    let r = refusal(Status::Ok, "Bad Code!", "line\nbreak");
    let f = encode_response(&r).unwrap();
    match decode_response(&f).unwrap() {
        Response::Refused {
            status,
            code,
            message,
        } => {
            assert_eq!(status, Status::Indeterminate);
            assert_eq!(code, "refused");
            assert_eq!(message, "linebreak");
        }
        Response::Ok(_) => panic!(),
    }
    let long = refusal(Status::Denied, "x", &"é".repeat(2000));
    assert!(encode_response(&long).is_ok());
}

#[test]
fn reader_refuses_oversize_before_reading_the_body() {
    let mut f = Vec::from(REQUEST_MAGIC);
    f.extend_from_slice(&[VERSION, KIND_TOOL_CALL]);
    f.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut r = std::io::Cursor::new(f);
    assert!(matches!(
        read_request_frame(&mut r),
        Err(ReadError::Header(DecodeError::TooLong))
    ));
    let mut empty = std::io::Cursor::new(Vec::<u8>::new());
    assert!(matches!(
        read_request_frame(&mut empty),
        Err(ReadError::Closed)
    ));
    let mut short = std::io::Cursor::new(b"DKY".to_vec());
    assert!(matches!(
        read_request_frame(&mut short),
        Err(ReadError::Header(DecodeError::Short))
    ));
}
