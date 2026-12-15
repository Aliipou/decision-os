//! Shared fixtures: fixed keys, in-memory trust anchors, record builders.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_authority::{OwnerKind, TrustAnchor, TrustAnchors};
use dos_core::sign::SigningKey;
use dos_core::store::StoreError;
use dos_ownership::{AdmittedRecord, EpochFloors, OwnerRecord, Registry, admit};

pub const NOW: i64 = 1_000_000;
pub const FAR: i64 = 10_000_000;

/// Deterministic key number `n` (n != 0).
pub fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

pub fn kid(n: u8) -> String {
    key(n).kid().to_hex()
}

/// Human owners are keys 1..=9, machines are keys 100.. (never trust anchors).
pub fn human(n: u8) -> String {
    kid(n)
}
pub fn machine(n: u8) -> String {
    kid(100 + n)
}

pub struct Anchors {
    pub list: Vec<(String, TrustAnchor)>,
    pub fail: bool,
}

impl Anchors {
    /// Humans 1..=9, each owning `*`, plus a machine anchor for key 50.
    pub fn standard() -> Anchors {
        let mut list = Vec::new();
        for n in 1..=9u8 {
            list.push((
                kid(n),
                TrustAnchor {
                    key: key(n).verifying_key().to_bytes(),
                    domain: vec!["*".to_string()],
                    kind: OwnerKind::Human,
                },
            ));
        }
        list.push((
            kid(50),
            TrustAnchor {
                key: key(50).verifying_key().to_bytes(),
                domain: vec!["*".to_string()],
                kind: OwnerKind::Machine,
            },
        ));
        Anchors { list, fail: false }
    }

    pub fn with_domain(n: u8, domain: &[&str]) -> Anchors {
        Anchors {
            list: vec![(
                kid(n),
                TrustAnchor {
                    key: key(n).verifying_key().to_bytes(),
                    domain: domain.iter().map(|s| s.to_string()).collect(),
                    kind: OwnerKind::Human,
                },
            )],
            fail: false,
        }
    }
}

impl TrustAnchors for Anchors {
    fn anchor(&self, kid: &str, _now: i64) -> Result<Option<TrustAnchor>, StoreError> {
        if self.fail {
            return Err(StoreError::Unavailable);
        }
        Ok(self
            .list
            .iter()
            .find(|(k, _)| k == kid)
            .map(|(_, a)| a.clone()))
    }
}

/// A human's self-title over `pattern`, live for [0, FAR), epoch 1.
pub fn title(pattern: &str, owner: u8) -> OwnerRecord {
    OwnerRecord {
        resource: pattern.to_string(),
        owner: human(owner),
        kind: OwnerKind::Human,
        signer: human(owner),
        not_before_ms: 0,
        expires_at_ms: FAR,
        epoch: 1,
    }
}

/// Machine `m` holds `pattern`, signed by human `by`.
pub fn machine_title(pattern: &str, m: u8, by: u8) -> OwnerRecord {
    OwnerRecord {
        resource: pattern.to_string(),
        owner: machine(m),
        kind: OwnerKind::Machine,
        signer: human(by),
        not_before_ms: 0,
        expires_at_ms: FAR,
        epoch: 1,
    }
}

pub fn machine_resource(m: u8) -> String {
    format!("machine:{}", machine(m))
}

pub fn admitted(r: OwnerRecord) -> AdmittedRecord {
    admit(r, &Anchors::standard(), NOW).unwrap()
}

pub fn registry(records: Vec<OwnerRecord>) -> Registry {
    Registry::new(records.into_iter().map(admitted).collect())
}

pub fn no_floor() -> EpochFloors {
    EpochFloors::default()
}
