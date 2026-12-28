//! The requester's disclosure manifest: material risks, deferred costs, coupled obligations.
//!
//! Every item is typed: a code from a closed vocabulary, integers, identifiers. There is no
//! free-text field, so nothing the requester writes as prose reaches the rendering; the
//! rendering's sentences are the kernel's fixed templates (`render.rs`). The requester signs
//! the manifest and attests it is complete. A consent names the manifest by digest, so the
//! manifest the person saw is the one the record carries. Omission of a disclosure the
//! attested effects require voids the consent mechanically (`DisclosureOmitted`); a false or
//! omitted disclosure found later voids it through a k-of-n fraud finding (`record.rs`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::canon::{Number, Value, to_jcs};
use dos_core::sign::{Domain, Signature, SigningKey, VerifyingKey};

use crate::error::Refusal;
use crate::request::sha256_hex;

/// Most items of each list (legibility).
pub const MAX_ITEMS: usize = 8;
/// Longest identifier (kid, payee, counterparty).
pub const MAX_ID_LEN: usize = 64;

/// A material risk, by code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RiskCode {
    Irreversible,
    FinancialLoss,
    DataDisclosure,
    ServiceLoss,
    LegalExposure,
}

/// A coupled obligation, by code. The `Waive*` codes would give up an inalienable right: any
/// consent whose manifest carries one is refused even when signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObligationCode {
    Subscription,
    AutoRenewal,
    Exclusivity,
    DataRetention,
    Penalty,
    Collateral,
    WaiveRevocation,
    WaiveExit,
    WaiveAppeal,
    WaiveBodilyIntegrity,
}

impl RiskCode {
    pub const ALL: [RiskCode; 5] = [
        RiskCode::Irreversible,
        RiskCode::FinancialLoss,
        RiskCode::DataDisclosure,
        RiskCode::ServiceLoss,
        RiskCode::LegalExposure,
    ];
    pub fn code(self) -> &'static str {
        match self {
            RiskCode::Irreversible => "irreversible",
            RiskCode::FinancialLoss => "financial_loss",
            RiskCode::DataDisclosure => "data_disclosure",
            RiskCode::ServiceLoss => "service_loss",
            RiskCode::LegalExposure => "legal_exposure",
        }
    }
}

impl ObligationCode {
    pub const ALL: [ObligationCode; 10] = [
        ObligationCode::Subscription,
        ObligationCode::AutoRenewal,
        ObligationCode::Exclusivity,
        ObligationCode::DataRetention,
        ObligationCode::Penalty,
        ObligationCode::Collateral,
        ObligationCode::WaiveRevocation,
        ObligationCode::WaiveExit,
        ObligationCode::WaiveAppeal,
        ObligationCode::WaiveBodilyIntegrity,
    ];
    pub fn code(self) -> &'static str {
        match self {
            ObligationCode::Subscription => "subscription",
            ObligationCode::AutoRenewal => "auto_renewal",
            ObligationCode::Exclusivity => "exclusivity",
            ObligationCode::DataRetention => "data_retention",
            ObligationCode::Penalty => "penalty",
            ObligationCode::Collateral => "collateral",
            ObligationCode::WaiveRevocation => "waive_revocation",
            ObligationCode::WaiveExit => "waive_exit",
            ObligationCode::WaiveAppeal => "waive_appeal",
            ObligationCode::WaiveBodilyIntegrity => "waive_bodily_integrity",
        }
    }
    /// True for an obligation that gives up an inalienable right.
    pub fn is_inalienable_waiver(self) -> bool {
        matches!(
            self,
            ObligationCode::WaiveRevocation
                | ObligationCode::WaiveExit
                | ObligationCode::WaiveAppeal
                | ObligationCode::WaiveBodilyIntegrity
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Risk {
    pub code: RiskCode,
    /// Worst-case loss in minor units of `currency`, if bounded.
    pub max_loss_minor: Option<u64>,
    pub currency: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cost {
    pub amount_minor: u64,
    pub currency: String,
    pub due_ms: i64,
    pub payee: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Obligation {
    pub code: ObligationCode,
    pub counterparty: String,
    /// `None` is "no end date", rendered as such.
    pub until_ms: Option<i64>,
}

/// What the attested effects of an action require the manifest to disclose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Required {
    Risk(RiskCode),
    /// At least one deferred cost.
    Cost,
    Obligation(ObligationCode),
}

/// The manifest body (what is signed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disclosure {
    /// Kid (hex) of the requester, a registered human principal.
    pub requester: String,
    /// The request fingerprint (per-act) or standing scope this manifest is for.
    pub subject: String,
    pub risks: Vec<Risk>,
    pub costs: Vec<Cost>,
    pub obligations: Vec<Obligation>,
    /// The requester attests nothing material is left out. Must be `true`.
    pub complete: bool,
}

/// A manifest with the requester's signature (domain `consent`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDisclosure {
    pub body: Disclosure,
    pub signature: Signature,
}

pub(crate) fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.:".contains(&b))
}

pub(crate) fn currency_ok(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase())
}

pub(crate) fn int(n: i64) -> Result<Value, Refusal> {
    // I-JSON: integers beyond 2^53 are not exact; refuse rather than round.
    if n.unsigned_abs() > (1u64 << 53) {
        return Err(Refusal::ManifestMismatch);
    }
    #[allow(clippy::cast_precision_loss)]
    Number::new(n as f64)
        .map(Value::Number)
        .map_err(|_| Refusal::ManifestMismatch)
}

pub(crate) fn uint(n: u64) -> Result<Value, Refusal> {
    i64::try_from(n)
        .map_err(|_| Refusal::ManifestMismatch)
        .and_then(int)
}

fn st(x: &str) -> Value {
    Value::String(x.to_string())
}

impl Disclosure {
    /// Structural checks: identifiers, currencies, list bounds.
    pub fn well_formed(&self) -> bool {
        id_ok(&self.requester)
            && id_ok(&self.subject)
            && self.risks.len() <= MAX_ITEMS
            && self.costs.len() <= MAX_ITEMS
            && self.obligations.len() <= MAX_ITEMS
            && self.risks.iter().all(|r| {
                r.currency.as_deref().is_none_or(currency_ok)
                    && (r.max_loss_minor.is_none() || r.currency.is_some())
            })
            && self
                .costs
                .iter()
                .all(|c| currency_ok(&c.currency) && id_ok(&c.payee))
            && self.obligations.iter().all(|o| id_ok(&o.counterparty))
    }

    /// True if any obligation gives up an inalienable right.
    pub fn waives_inalienable(&self) -> bool {
        self.obligations
            .iter()
            .any(|o| o.code.is_inalienable_waiver())
    }

    /// True if the manifest discloses `req`.
    pub fn discloses(&self, req: Required) -> bool {
        match req {
            Required::Risk(c) => self.risks.iter().any(|r| r.code == c),
            Required::Cost => !self.costs.is_empty(),
            Required::Obligation(c) => self.obligations.iter().any(|o| o.code == c),
        }
    }

    /// The canonical value that is signed and digested.
    pub fn to_value(&self) -> Result<Value, Refusal> {
        if !self.well_formed() {
            return Err(Refusal::ManifestMismatch);
        }
        let mut risks = Vec::new();
        for r in &self.risks {
            risks.push(Value::Object(alloc::vec![
                ("code".to_string(), st(r.code.code())),
                (
                    "max_loss_minor".to_string(),
                    match r.max_loss_minor {
                        None => Value::Null,
                        Some(n) => uint(n)?,
                    }
                ),
                (
                    "currency".to_string(),
                    r.currency.as_deref().map_or(Value::Null, st)
                ),
            ]));
        }
        let mut costs = Vec::new();
        for c in &self.costs {
            costs.push(Value::Object(alloc::vec![
                ("amount_minor".to_string(), uint(c.amount_minor)?),
                ("currency".to_string(), st(&c.currency)),
                ("due_ms".to_string(), int(c.due_ms)?),
                ("payee".to_string(), st(&c.payee)),
            ]));
        }
        let mut obligations = Vec::new();
        for o in &self.obligations {
            obligations.push(Value::Object(alloc::vec![
                ("code".to_string(), st(o.code.code())),
                ("counterparty".to_string(), st(&o.counterparty)),
                (
                    "until_ms".to_string(),
                    match o.until_ms {
                        None => Value::Null,
                        Some(t) => int(t)?,
                    }
                ),
            ]));
        }
        Ok(Value::Object(alloc::vec![
            ("type".to_string(), st("disclosure")),
            ("v".to_string(), int(1)?),
            ("requester".to_string(), st(&self.requester)),
            ("subject".to_string(), st(&self.subject)),
            ("risks".to_string(), Value::Array(risks)),
            ("costs".to_string(), Value::Array(costs)),
            ("obligations".to_string(), Value::Array(obligations)),
            ("complete".to_string(), Value::Bool(self.complete)),
        ]))
    }

    pub fn to_jcs(&self) -> Result<alloc::vec::Vec<u8>, Refusal> {
        to_jcs(&self.to_value()?).map_err(|_| Refusal::ManifestMismatch)
    }

    /// Lowercase hex SHA-256 of the JCS.
    pub fn digest(&self) -> Result<String, Refusal> {
        Ok(sha256_hex(&self.to_jcs()?))
    }

    /// Signs as the requester (for the requester's client and for tests).
    pub fn sign(self, key: &SigningKey) -> Result<SignedDisclosure, Refusal> {
        let sig = key.sign(Domain::Consent, &self.to_jcs()?);
        Ok(SignedDisclosure {
            body: self,
            signature: sig,
        })
    }
}

impl SignedDisclosure {
    pub fn verify(&self, key: &[u8; 32]) -> Result<(), Refusal> {
        let vk = VerifyingKey::from_bytes(key).map_err(|_| Refusal::ManifestUnsigned)?;
        vk.verify(Domain::Consent, &self.body.to_jcs()?, &self.signature)
            .map_err(|_| Refusal::ManifestUnsigned)
    }
}
