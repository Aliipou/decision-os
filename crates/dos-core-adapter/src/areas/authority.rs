//! The `authority` area (spec/authority.md, "Conformance input"): signed capability
//! chains (format v2) through `dos_authority::verify_chain`.
//!
//! `{"op":"verify_chain","chain":[<link>...],"trusted_keys":["<64 hex>"...],
//!   "now_ms":<int>,"min_epoch":<int>,"revoked":["<64 hex id>"...]}`
//! -> `{"ok":{"root_kid":"<32 hex>","ids":["<64 hex>"...],"leaf_subject":"<s>"}}` or
//! `{"error":"<authority code>"}`. The chain is decoded by the crate's strict byte decoder
//! (`parse_chain`) from the runner's encoding of `chain`. Malformed input is
//! `invalid_input`, never a panic.

use dos_authority::cap::{CapId, parse_chain};
use dos_authority::{OwnerKind, TrustAnchor, TrustAnchors, verify_chain};
use dos_conformance::json::{self, Json};
use dos_conformance::protocol::Output;
use dos_core::sign::{VerifyingKey, hex_decode_array};
use dos_core::store::{KeyStore, RevocationSource, StoreError};

use super::conv::invalid;

struct Keys(Vec<(String, [u8; 32])>);

impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.0.iter().find(|(k, _)| k == kid).map(|(_, v)| *v))
    }
}

/// `verify_chain` is owned-only since E15. The vectors' `trusted_keys` carry no owner, so each one
/// is a human anchor whose domain is everything (`*`, written out as E15 requires). That is the
/// same convention as the crate's own test `Keys::trusting`. The owner check is then a no-op for
/// these vectors, and their verdicts are those of the chain checks they were written for.
impl TrustAnchors for Keys {
    fn anchor(&self, kid: &str, now: i64) -> Result<Option<TrustAnchor>, StoreError> {
        Ok(self.verifying_key(kid, now)?.map(|key| TrustAnchor {
            key,
            domain: vec!["*".to_string()],
            kind: OwnerKind::Human,
        }))
    }
}

struct Revs {
    revoked: Vec<String>,
    min_epoch: u64,
}

impl RevocationSource for Revs {
    fn any_revoked(&self, ids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(ids.iter().any(|i| self.revoked.contains(i)))
    }
    fn min_epoch(&self, _root_kid: &str) -> Result<u64, StoreError> {
        Ok(self.min_epoch)
    }
}

fn int(j: &Json) -> Option<i64> {
    match j {
        Json::Number(n) => n.lexeme().parse::<i64>().ok(),
        _ => None,
    }
}

fn strings(j: &Json) -> Option<Vec<String>> {
    j.as_array()?.iter().map(Json::as_string).collect()
}

fn verify(input: &Json) -> Option<Output> {
    let chain = input.get("chain")?;
    chain.as_array()?;
    let mut keys = Vec::new();
    for hex in strings(input.get("trusted_keys")?)? {
        let bytes = hex_decode_array::<32>(&hex).ok()?;
        let kid = VerifyingKey::from_bytes(&bytes).ok()?.kid().to_hex();
        keys.push((kid, bytes));
    }
    let now = int(input.get("now_ms")?)?;
    let min_epoch = u64::try_from(int(input.get("min_epoch")?)?).ok()?;
    let revoked = strings(input.get("revoked")?)?;
    if revoked.iter().any(|r| CapId::from_hex(r).is_err()) {
        return None;
    }
    let revs = Revs { revoked, min_epoch };
    let result = parse_chain(json::write(chain).as_bytes())
        .and_then(|c| verify_chain(&c, &Keys(keys), &revs, now));
    Some(match result {
        Ok(v) => Output::Ok(Json::obj([
            ("root_kid", Json::str(&v.root_kid().to_hex())),
            (
                "ids",
                Json::Array(v.ids().iter().map(|i| Json::str(&i.to_hex())).collect()),
            ),
            ("leaf_subject", Json::str(v.leaf().subject())),
        ])),
        Err(e) => Output::Error(e.code().into()),
    })
}

pub fn handle(input: &Json) -> Output {
    match input.get("op").and_then(Json::as_string).as_deref() {
        Some("verify_chain") => verify(input).unwrap_or_else(invalid),
        _ => invalid(),
    }
}

/// The `conformance/vectors/authority/` files are generated here, deterministically
/// (Ed25519 signatures are deterministic, keys are fixed). Every file must equal what
/// this generator produces and its `expected` must equal what `handle` returns. Vectors
/// are append-only: `DOS_WRITE_NEW_VECTORS=1` writes only files that do not exist yet and
/// never rewrites one.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod vectors {
    use super::handle;
    use dos_authority::cap::{Capability, Link, MAX_CHAIN_LEN, Right, RightSet, SignedCapability};
    use dos_conformance::json::parse;
    use dos_conformance::protocol::Output;
    use dos_core::sign::{Domain, SigningKey};
    use serde_json::{Value, json};
    use std::path::PathBuf;

    const ROOT_SECRET: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const NOW: i64 = 1_000_000;
    const FAR: i64 = 10_000_000;
    const DX: [Right; 2] = [Right::Delegate, Right::Execute];
    const X: [Right; 1] = [Right::Execute];
    const SOURCE: &str = "E16 (ESCALATION.md, approved 2026-12-02): APS draft-04 section 4.2 not_before and depth counter; spec/authority.md";

    fn root() -> SigningKey {
        SigningKey::from_bytes(&dos_core::sign::hex_decode_array::<32>(ROOT_SECRET).unwrap())
    }
    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn kid(k: &SigningKey) -> String {
        k.kid().to_hex()
    }

    /// A link signed by `signer`, no minting rule applied (the verifier decides).
    #[allow(clippy::too_many_arguments)]
    fn link(
        signer: &SigningKey,
        subject: &str,
        resource: &str,
        rights: &[Right],
        nb: i64,
        exp: i64,
        rem: u8,
        parent: Option<&SignedCapability>,
    ) -> SignedCapability {
        let l = match parent {
            None => Link::Root,
            Some(p) => Link::Delegated {
                parent: *p.id(),
                issuer_key: Box::new(signer.verifying_key()),
            },
        };
        let cap = Capability::new(
            signer.kid(),
            subject.into(),
            vec![resource.into()],
            RightSet::of(rights),
            nb,
            exp,
            1,
            rem,
            l,
        )
        .unwrap();
        SignedCapability::sign(cap, signer).unwrap()
    }

    fn to_json(l: &SignedCapability) -> Value {
        serde_json::from_slice(&l.to_jcs().unwrap()).unwrap()
    }

    fn chain_json(c: &[SignedCapability]) -> Value {
        Value::Array(c.iter().map(to_json).collect())
    }

    /// root -> key(1) -> "agent:x" with the given starts and budgets.
    fn pair(p_nb: i64, p_rem: u8, c_nb: i64, c_rem: u8) -> Vec<SignedCapability> {
        let p = link(
            &root(),
            &kid(&key(1)),
            "tool:*",
            &DX,
            p_nb,
            FAR,
            p_rem,
            None,
        );
        let c = link(&key(1), "agent:x", "tool:a", &X, c_nb, FAR, c_rem, Some(&p));
        vec![p, c]
    }

    fn deep(links: usize, root_rem: u8) -> Vec<SignedCapability> {
        let mut c = vec![link(
            &root(),
            &kid(&key(1)),
            "tool:*",
            &DX,
            0,
            FAR,
            root_rem,
            None,
        )];
        for i in 1..links {
            let rem = c[i - 1].capability().remaining().saturating_sub(1);
            let next = kid(&key(i as u8 + 1));
            let l = link(
                &key(i as u8),
                &next,
                "tool:*",
                &DX,
                0,
                FAR,
                rem,
                Some(&c[i - 1]),
            );
            c.push(l);
        }
        c
    }

    fn input(chain: Value, now: i64) -> Value {
        json!({
            "op": "verify_chain",
            "chain": chain,
            "trusted_keys": [root().verifying_key().to_hex()],
            "now_ms": now,
            "min_epoch": 0,
            "revoked": [],
        })
    }

    fn ok_for(c: &[SignedCapability]) -> Value {
        json!({"ok": {
            "root_kid": kid(&root()),
            "ids": c.iter().map(|l| l.id().to_hex()).collect::<Vec<_>>(),
            "leaf_subject": c.last().unwrap().capability().subject(),
        }})
    }

    fn set_body(link: &mut Value, name: &str, v: Value) {
        link["cap"][name] = v;
    }

    /// A root-signed body in the pre-E16 v1 format.
    fn v1_root() -> Value {
        let body = json!({
            "epoch": 1, "expires_at_ms": FAR, "kid": kid(&root()),
            "resources": ["tool:*"], "rights": ["delegate", "execute"],
            "subject": "agent:x", "v": 1,
        });
        let jcs = serde_json::to_vec(&body).unwrap(); // keys already in JCS order, ASCII
        let sig = root().sign(Domain::Capability, &jcs);
        json!({"cap": body, "sig": sig.to_hex()})
    }

    /// (name, input, expected, note).
    fn cases() -> Vec<(&'static str, Value, Value, &'static str)> {
        let mut v = Vec::new();
        let c = pair(0, 1, 0, 0);
        v.push((
            "v2-valid-pair",
            input(chain_json(&c), NOW),
            ok_for(&c),
            "a v2 chain within its interval and budget verifies",
        ));
        let c = pair(NOW, 1, NOW, 0);
        v.push((
            "v2-not-before-inclusive",
            input(chain_json(&c), NOW),
            ok_for(&c),
            "now == not_before_ms is valid",
        ));
        v.push((
            "v2-not-yet-valid-root",
            input(chain_json(&c), NOW - 1),
            json!({"error": "not_yet_valid"}),
            "one ms before the root's not_before_ms",
        ));
        let c = pair(0, 1, NOW + 1, 0);
        v.push((
            "v2-not-yet-valid-leaf",
            input(chain_json(&c), NOW),
            json!({"error": "not_yet_valid"}),
            "every link must satisfy not_before_ms <= now",
        ));
        let c = pair(NOW - 10, 1, NOW - 20, 0);
        v.push((
            "v2-not-before-lowered",
            input(chain_json(&c), NOW),
            json!({"error": "not_before_lowered"}),
            "child starts before its parent although both are live: attenuation refuses",
        ));
        let r = link(&root(), "agent:x", "tool:a", &X, NOW + 5, NOW, 0, None);
        v.push((
            "v2-expired-reported-before-not-yet-valid",
            input(chain_json(&[r]), NOW),
            json!({"error": "expired"}),
            "both liveness failures: expired is checked first",
        ));
        let c = pair(0, 0, 0, 0);
        v.push((
            "v2-depth-exhausted",
            input(chain_json(&c), NOW),
            json!({"error": "depth_exhausted"}),
            "parent remaining 0 cannot delegate",
        ));
        let c = pair(0, 3, 0, 3);
        v.push((
            "v2-depth-not-decremented",
            input(chain_json(&c), NOW),
            json!({"error": "depth_extended"}),
            "child remaining must be <= parent remaining - 1",
        ));
        let c = pair(0, 1, 0, 255);
        v.push((
            "v2-depth-raised",
            input(chain_json(&c), NOW),
            json!({"error": "depth_extended"}),
            "child remaining above its parent's",
        ));
        let c = deep(3, 2);
        v.push((
            "v2-depth-budget-exact",
            input(chain_json(&c), NOW),
            ok_for(&c),
            "remaining 2 at the root allows exactly two delegation steps",
        ));
        let c = deep(4, 2);
        v.push((
            "v2-depth-budget-exceeded",
            input(chain_json(&c), NOW),
            json!({"error": "depth_exhausted"}),
            "a third step below remaining 2 is refused, far below MAX_CHAIN_LEN",
        ));
        let c = deep(MAX_CHAIN_LEN + 1, 255);
        v.push((
            "v2-hard-cap-backstop",
            input(chain_json(&c), NOW),
            json!({"error": "chain_too_long"}),
            "MAX_CHAIN_LEN (16) still bounds a chain with budget to spare",
        ));
        let mut c = chain_json(&pair(NOW + 1, 1, NOW + 1, 0));
        set_body(&mut c[0], "not_before_ms", json!(0));
        v.push((
            "v2-not-before-tampered",
            input(c, NOW),
            json!({"error": "bad_signature"}),
            "not_before_ms is covered by the signature",
        ));
        let mut c = chain_json(&pair(0, 1, 0, 0));
        set_body(&mut c[1], "remaining", json!(256));
        v.push((
            "v2-remaining-out-of-range",
            input(c, NOW),
            json!({"error": "bad_value"}),
            "remaining is 0..=255",
        ));
        let mut c = chain_json(&pair(0, 1, 0, 0));
        c[1]["cap"].as_object_mut().unwrap().remove("remaining");
        v.push((
            "v2-remaining-missing",
            input(c, NOW),
            json!({"error": "bad_shape"}),
            "both new members are required in v2",
        ));
        v.push((
            "v1-capability-refused",
            input(json!([v1_root()]), NOW),
            json!({"error": "bad_version"}),
            "a genuinely root-signed v1 capability is refused (fail closed, no external users)",
        ));
        let mut l = v1_root();
        set_body(&mut l, "v", json!(2));
        v.push((
            "v1-relabelled-v2-refused",
            input(json!([l]), NOW),
            json!({"error": "bad_shape"}),
            "changing only v leaves the body without not_before_ms and remaining",
        ));
        v
    }

    fn dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/vectors/authority")
    }

    fn file_text(name: &str, inp: &Value, exp: &Value, note: &str) -> String {
        let doc = json!({
            "v": 1,
            "area": "authority",
            "name": name,
            "input": inp,
            "expected": exp,
            "source": format!("{SOURCE}. {note}"),
        });
        let mut s = serde_json::to_string_pretty(&doc).unwrap();
        s.push('\n');
        s
    }

    #[test]
    fn generated_vectors_match_files_and_handler() {
        let write = std::env::var("DOS_WRITE_NEW_VECTORS").is_ok_and(|v| v == "1");
        for (name, inp, exp, note) in cases() {
            // The handler gives the expected answer.
            let req = parse(&serde_json::to_string(&inp).unwrap()).unwrap();
            let want = Output::from_json(&parse(&exp.to_string()).unwrap(), false).unwrap();
            assert_eq!(handle(&req), want, "{name}");
            // The file on disk is exactly the generated one (append-only).
            let path = dir().join(format!("{name}.json"));
            let text = file_text(name, &inp, &exp, note);
            if !path.exists() && write {
                std::fs::create_dir_all(dir()).unwrap();
                std::fs::write(&path, &text).unwrap();
            }
            let on_disk = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{name}: {e} (generate with DOS_WRITE_NEW_VECTORS=1)"));
            assert_eq!(on_disk, text, "{name} differs from the generator");
        }
    }

    #[test]
    fn malformed_input_is_invalid() {
        let bad = |s: &str| handle(&parse(s).unwrap());
        let inv = Output::Error("invalid_input".into());
        assert_eq!(bad(r#"{}"#), inv);
        assert_eq!(bad(r#"{"op":"verify_chain"}"#), inv);
        assert_eq!(
            bad(
                r#"{"op":"verify_chain","chain":{},"trusted_keys":[],"now_ms":0,"min_epoch":0,"revoked":[]}"#
            ),
            inv
        );
        assert_eq!(
            bad(
                r#"{"op":"verify_chain","chain":[],"trusted_keys":["zz"],"now_ms":0,"min_epoch":0,"revoked":[]}"#
            ),
            inv
        );
        assert_eq!(
            bad(
                r#"{"op":"verify_chain","chain":[],"trusted_keys":[],"now_ms":0,"min_epoch":0,"revoked":[]}"#
            ),
            Output::Error("empty_chain".into())
        );
    }
}
