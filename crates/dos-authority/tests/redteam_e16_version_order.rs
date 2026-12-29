//! Red team E16: spec/authority.md says a body whose `v` is not 2 is refused with
//! `bad_version` "before any other member is read". The decoder rejects unknown members
//! first, so a v1 (or v3) body carrying any extra member reports `bad_shape`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_authority::AuthorityError;
use dos_authority::cap::Capability;
use dos_core::canon;

#[test]
fn wrong_version_with_extra_member_is_bad_version() {
    let c = chain3();
    let body = String::from_utf8(c[0].capability().to_jcs().unwrap()).unwrap();
    for v in ["1", "3"] {
        let mutated = body.replacen("\"v\":2", &format!("\"v\":{v},\"zzz\":0"), 1);
        assert_ne!(mutated, body);
        let val = canon::parse_strict(mutated.as_bytes()).unwrap();
        assert_eq!(
            Capability::from_value(&val).unwrap_err(),
            AuthorityError::BadVersion,
            "v={v} with an extra member"
        );
    }
}
