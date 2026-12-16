//! No covert channel between agent sessions (workstream D, `design/nosuper.md`, J5-23).
//!
//! Agents share a medium only through objects the gateway mediates (a file path, a URL, a
//! key, a queue). [`FlowGuard`] records, per object, which session last wrote it, and
//! refuses a read by another session unless the owner authorised that channel (an
//! owner-signed [`ChannelGrant`]). Every authorised crossing is returned to the caller for
//! the audit log, so state is shared only through audited, owner-authorised channels.
//!
//! Objects come from [`objects_of`]: one object per locator argument (`path`, `uri`, `url`,
//! `file`, `key`, `channel`, `topic`, `repo`, ...) as `<server>:<value>`, and the
//! server-wide object `<server>:` for a call with no locator (a clipboard, a "last result").
//! An unclassified tool is treated as read and write. Over-approximation is the safe side.
//!
//! What it does NOT do: timing or resource-exhaustion channels, channels outside the
//! gateway (a shared disk the agents reach without a tool call), content the upstream
//! service derives from other users' data. See the design's threat model.

use std::collections::BTreeMap;
use std::sync::Mutex;

use dos_core::canon::{Number, Value, parse_strict, to_jcs};
use dos_core::sign::{Domain, Kid, Signature, VerifyingKey};
use dos_core::store::StoreError;

/// Argument names that name a shared object.
pub const LOCATOR_KEYS: [&str; 14] = [
    "path",
    "uri",
    "url",
    "file",
    "filename",
    "key",
    "name",
    "channel",
    "topic",
    "repo",
    "to",
    "destination",
    "source",
    "queue",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    /// Unclassified: both.
    ReadWrite,
}

impl Access {
    fn reads(self) -> bool {
        matches!(self, Access::Read | Access::ReadWrite)
    }
    fn writes(self) -> bool {
        matches!(self, Access::Write | Access::ReadWrite)
    }
}

/// The objects a call touches.
pub fn objects_of(server: &str, payload: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Value::Object(m) = payload {
        for (k, v) in m {
            if LOCATOR_KEYS.contains(&k.to_ascii_lowercase().as_str())
                && let Value::String(s) = v
            {
                out.push(format!("{server}:{s}"));
            }
        }
    }
    if out.is_empty() {
        out.push(format!("{server}:"));
    }
    out.sort();
    out.dedup();
    out
}

/// Which session last wrote each object. Shared by every session of the gateway.
pub trait FlowLedger {
    fn last_writer(&self, object: &str) -> Result<Option<String>, StoreError>;
    fn record_write(&self, object: &str, session: &str) -> Result<(), StoreError>;
}

#[derive(Default)]
pub struct MemoryFlowLedger(Mutex<BTreeMap<String, String>>);

impl FlowLedger for MemoryFlowLedger {
    fn last_writer(&self, object: &str) -> Result<Option<String>, StoreError> {
        let m = self.0.lock().map_err(|_| StoreError::Unavailable)?;
        Ok(m.get(object).cloned())
    }
    fn record_write(&self, object: &str, session: &str) -> Result<(), StoreError> {
        let mut m = self.0.lock().map_err(|_| StoreError::Unavailable)?;
        m.insert(object.to_owned(), session.to_owned());
        Ok(())
    }
}

/// An owner-authorised channel: session `from` may pass objects under `object_prefix` to
/// session `to` until `expires_at_ms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelGrant {
    pub from: String,
    pub to: String,
    pub object_prefix: String,
    pub expires_at_ms: i64,
}

const GRANT_TYPE: &str = "channel-grant/v1";
const GRANT_FIELDS: [&str; 6] = [
    "type",
    "owner",
    "from",
    "to",
    "object_prefix",
    "expires_at_ms",
];

/// The bytes the owner signs for a channel grant (domain `consent`).
pub fn channel_grant_bytes(owner_kid_hex: &str, g: &ChannelGrant) -> Option<Vec<u8>> {
    let v = Value::Object(vec![
        ("type".into(), Value::String(GRANT_TYPE.into())),
        ("owner".into(), Value::String(owner_kid_hex.into())),
        ("from".into(), Value::String(g.from.clone())),
        ("to".into(), Value::String(g.to.clone())),
        (
            "object_prefix".into(),
            Value::String(g.object_prefix.clone()),
        ),
        (
            "expires_at_ms".into(),
            Value::Number(Number::new(g.expires_at_ms as f64).ok()?),
        ),
    ]);
    to_jcs(&v).ok()
}

/// Channel grants verified against the owner's key. Only the owner adds them.
pub struct OwnerChannels {
    owner: VerifyingKey,
    grants: Mutex<Vec<ChannelGrant>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    Malformed,
    NotOwner,
    BadSignature,
    BadOwnerKey,
    Unavailable,
}

impl OwnerChannels {
    pub fn new(owner_key: &[u8; 32]) -> Result<OwnerChannels, GrantError> {
        let owner = VerifyingKey::from_bytes(owner_key).map_err(|_| GrantError::BadOwnerKey)?;
        if owner.is_conformance_test_key() {
            return Err(GrantError::BadOwnerKey);
        }
        Ok(OwnerChannels {
            owner,
            grants: Mutex::new(Vec::new()),
        })
    }

    /// Adds a grant from its signed bytes. Exact member set, owner kid, strict signature.
    pub fn add(&self, bytes: &[u8], sig_hex: &str) -> Result<ChannelGrant, GrantError> {
        let v = parse_strict(bytes).map_err(|_| GrantError::Malformed)?;
        let Value::Object(m) = &v else {
            return Err(GrantError::Malformed);
        };
        if m.len() != GRANT_FIELDS.len()
            || !m.iter().all(|(k, _)| GRANT_FIELDS.contains(&k.as_str()))
        {
            return Err(GrantError::Malformed);
        }
        let st = |k: &str| match m.iter().find(|(n, _)| n == k) {
            Some((_, Value::String(s))) if !s.is_empty() => Ok(s.clone()),
            _ => Err(GrantError::Malformed),
        };
        if st("type")? != GRANT_TYPE {
            return Err(GrantError::Malformed);
        }
        let kid = Kid::from_hex(&st("owner")?).map_err(|_| GrantError::Malformed)?;
        if kid != self.owner.kid() {
            return Err(GrantError::NotOwner);
        }
        let exp = match m.iter().find(|(n, _)| n == "expires_at_ms") {
            Some((_, Value::Number(n))) if n.get().fract() == 0.0 => n.get() as i64,
            _ => return Err(GrantError::Malformed),
        };
        let sig = Signature::from_hex(sig_hex).map_err(|_| GrantError::BadSignature)?;
        let jcs = to_jcs(&v).map_err(|_| GrantError::Malformed)?;
        self.owner
            .verify_with_kid(Domain::Consent, &jcs, &sig, &kid)
            .map_err(|_| GrantError::BadSignature)?;
        let g = ChannelGrant {
            from: st("from")?,
            to: st("to")?,
            object_prefix: st("object_prefix")?,
            expires_at_ms: exp,
        };
        self.grants
            .lock()
            .map_err(|_| GrantError::Unavailable)?
            .push(g.clone());
        Ok(g)
    }

    fn authorised(&self, from: &str, to: &str, object: &str, now: i64) -> Result<bool, StoreError> {
        let g = self.grants.lock().map_err(|_| StoreError::Unavailable)?;
        Ok(g.iter().any(|g| {
            g.from == from
                && g.to == to
                && object.starts_with(&g.object_prefix)
                && now < g.expires_at_ms
        }))
    }
}

/// Why a call was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FlowRefusal {
    /// `session` would read `object` last written by `writer` without an owner grant.
    CovertChannel {
        object: String,
        writer: String,
    },
    LedgerUnavailable,
    BadSession,
}

impl FlowRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            FlowRefusal::CovertChannel { .. } => "covert_channel",
            FlowRefusal::LedgerUnavailable => "flow_ledger_unavailable",
            FlowRefusal::BadSession => "bad_session",
        }
    }
}

/// An authorised crossing, for the audit log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crossing {
    pub object: String,
    pub from: String,
    pub to: String,
}

pub struct FlowGuard<L> {
    ledger: L,
    channels: Option<OwnerChannels>,
}

impl<L: FlowLedger> FlowGuard<L> {
    /// `channels: None`: no channel is authorised (full isolation).
    pub fn new(ledger: L, channels: Option<OwnerChannels>) -> FlowGuard<L> {
        FlowGuard { ledger, channels }
    }

    /// Checks every object before anything is recorded; then records the writes. Returns
    /// the authorised crossings (to be audited). Any refusal records nothing.
    pub fn check(
        &self,
        session: &str,
        access: Access,
        objects: &[String],
        now_ms: i64,
    ) -> Result<Vec<Crossing>, FlowRefusal> {
        if session.is_empty() || session.chars().any(char::is_control) {
            return Err(FlowRefusal::BadSession);
        }
        let mut crossings = Vec::new();
        if access.reads() {
            for o in objects {
                let w = self
                    .ledger
                    .last_writer(o)
                    .map_err(|_| FlowRefusal::LedgerUnavailable)?;
                let Some(w) = w else { continue };
                if w == session {
                    continue;
                }
                let ok = match &self.channels {
                    Some(c) => c
                        .authorised(&w, session, o, now_ms)
                        .map_err(|_| FlowRefusal::LedgerUnavailable)?,
                    None => false,
                };
                if !ok {
                    return Err(FlowRefusal::CovertChannel {
                        object: o.clone(),
                        writer: w,
                    });
                }
                crossings.push(Crossing {
                    object: o.clone(),
                    from: w,
                    to: session.to_owned(),
                });
            }
        }
        if access.writes() {
            for o in objects {
                self.ledger
                    .record_write(o, session)
                    .map_err(|_| FlowRefusal::LedgerUnavailable)?;
            }
        }
        Ok(crossings)
    }
}
