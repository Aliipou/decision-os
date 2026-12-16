//! Identifier rules. Every id is checked before it is used; a bad id refuses.
//!
//! * object: 1..=256 printable ASCII bytes (0x21..=0x7e), no `*` (a query and a title are
//!   about one concrete object, never a pattern).
//! * person: the 32 lowercase hex characters of a `dos_core::sign::Kid` (the person's key).
//! * entity: `entity:` followed by at least one character, and a valid object id.
//! * party: a person or an entity. Machines and agents are never parties: they hold nothing.
//! * digest: 64 lowercase hex characters, not all zero (a reference to off-registry
//!   evidence: a deed text, the grounds of a challenge, an award).

/// Longest id in bytes.
pub const MAX_ID_BYTES: usize = 256;

fn printable(s: &str) -> bool {
    s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn object_is_valid(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID_BYTES && printable(s) && !s.contains('*')
}

pub fn is_person_id(s: &str) -> bool {
    lower_hex(s, 32)
}

pub fn is_entity_id(s: &str) -> bool {
    s.len() > "entity:".len() && s.starts_with("entity:") && object_is_valid(s)
}

pub fn is_party_id(s: &str) -> bool {
    is_person_id(s) || is_entity_id(s)
}

pub fn is_digest(s: &str) -> bool {
    lower_hex(s, 64) && s.bytes().any(|b| b != b'0')
}

/// A commons pattern in the genesis: an exact object id or a prefix ending in `*`
/// (the `*` only last), as `dos_authority::cap::resource_is_valid`, printable ASCII.
pub fn commons_pattern_is_valid(p: &str) -> bool {
    dos_authority::cap::resource_is_valid(p) && printable(p) && p != "*"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids() {
        assert!(object_is_valid("file:/a"));
        assert!(!object_is_valid(""));
        assert!(!object_is_valid("file:*"));
        assert!(!object_is_valid("a b"));
        assert!(!object_is_valid(&"x".repeat(257)));
        assert!(object_is_valid(&"x".repeat(256)));
        assert!(is_person_id("0123456789abcdef0123456789abcdef"));
        assert!(!is_person_id("0123456789ABCDEF0123456789abcdef"));
        assert!(!is_person_id("0123456789abcdef0123456789abcde"));
        assert!(is_entity_id("entity:x"));
        assert!(!is_entity_id("entity:"));
        assert!(!is_entity_id("machine:x"));
        assert!(is_digest(&"1".repeat(64)));
        assert!(!is_digest(&"0".repeat(64)));
        assert!(commons_pattern_is_valid("water:*"));
        assert!(!commons_pattern_is_valid("*"));
        assert!(!commons_pattern_is_valid("wa*ter"));
    }
}
