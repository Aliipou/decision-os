//! Stub (tests first).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub use dos_authority::OwnerKind;
use dos_authority::TrustAnchors;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipError {
    InvalidResource,
    NoOwner,
    Conflict,
    OrphanMachine,
    Cycle,
    TooDeep,
    LookThroughMismatch,
    StoreUnavailable,
    UntrustedSigner,
    MachineSigner,
    OutsideDomain,
    BadRecord,
    NotSelfTitle,
    KindMismatch,
}
impl OwnershipError {
    pub fn code(self) -> &'static str {
        ""
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerRecord {
    pub resource: String,
    pub owner: String,
    pub kind: OwnerKind,
    pub signer: String,
    pub not_before_ms: i64,
    pub expires_at_ms: i64,
    pub epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedRecord(OwnerRecord);
impl AdmittedRecord {
    pub fn record(&self) -> &OwnerRecord {
        &self.0
    }
}

pub fn admit(
    r: OwnerRecord,
    _a: &dyn TrustAnchors,
    _now: i64,
) -> Result<AdmittedRecord, OwnershipError> {
    Ok(AdmittedRecord(r))
}

#[derive(Clone, Debug, Default)]
pub struct EpochFloors(BTreeMap<String, u64>);
impl EpochFloors {
    pub fn set(&mut self, k: &str, e: u64) {
        self.0.insert(k.into(), e);
    }
    pub fn min_epoch(&self, _k: &str) -> u64 {
        0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Specificity(usize);
pub fn specificity(_p: &str, _r: &str) -> Option<Specificity> {
    None
}

pub struct Registry(Vec<OwnerRecord>);
impl Registry {
    pub fn new(v: Vec<AdmittedRecord>) -> Registry {
        Registry(v.into_iter().map(|a| a.0).collect())
    }
    pub fn empty() -> Registry {
        Registry(Vec::new())
    }
    pub fn owner_of(
        &self,
        _r: &str,
        _n: i64,
        _f: &EpochFloors,
    ) -> Result<OwnerRecord, OwnershipError> {
        Err(OwnershipError::NoOwner)
    }
    pub fn root_owner_of(
        &self,
        _r: &str,
        _n: i64,
        _f: &EpochFloors,
    ) -> Result<OwnerRecord, OwnershipError> {
        Err(OwnershipError::NoOwner)
    }
}
