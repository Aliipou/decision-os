//! Decision OS effect broker (`design/broker.md`).
//!
//! The broker performs typed effects itself instead of forwarding a tool call: filesystem
//! effects beneath a granted root (through one `cap_std::fs::Dir`), and HTTP requests to exact
//! granted origins. An effect runs only inside [`dos_pep::Pep::execute`]: a decision signed by
//! a trusted key, bound to the exact action (tool and arguments), permitting, unexpired, with
//! its one-time token spent now for the first time and an audit entry durable before the
//! effect. [`Broker::perform`] takes a [`Permit`], which only the PEP can build.
//!
//! Every path or URL that cannot be proven inside the grant refuses.

mod control;
mod fs;
mod http;
mod manifest;
mod path;
pub mod pure;
mod route;

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use dos_core::canon::Value;
use dos_core::store::{AuditSink, KeyStore, RevocationSource, SpentStore};
use dos_pep::{Executed, Pep, Permit, Refusal, Request};

pub use control::ControlPlane;
pub use http::{Resolver, SystemResolver};
pub use manifest::{
    EffectKind, FsGrant, Grant, HostGrant, HttpGrant, Manifest, ResourceType, Tool, seal_manifest,
    verify_manifest,
};
pub use route::{Connectors, Route, UNKNOWN_EFFECT};

/// Why the broker refused. `code` is stable: `manifest`, `grant`, `unknown_tool`,
/// `bad_argument`, `bad_path`, `bad_url`, `outside_grant`, `hard_link`, `too_large`, `io`,
/// `http`, `unknown_effect` ([`Connectors`]), `control_plane` ([`ControlPlane`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerError {
    pub code: &'static str,
    pub detail: String,
}

impl BrokerError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> BrokerError {
        BrokerError {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for BrokerError {}

/// What an effect returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    Read(Vec<u8>),
    /// Sorted entry names of a directory.
    Listing(Vec<String>),
    /// Sorted UTF-8 entry names of a directory that also holds `skipped` names that are not
    /// UTF-8; those are left out (never mangled), and counted so the caller knows.
    PartialListing {
        names: Vec<String>,
        skipped: u64,
    },
    Written {
        bytes: u64,
    },
    Deleted,
    /// Status and body. A redirect is returned here, never followed.
    Http {
        status: u16,
        body: Vec<u8>,
    },
}

/// The effect and resource a call would touch, known before it runs (for the audit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub effect: EffectKind,
    /// `fs:<connector>:<relative path>` or `http:<connector>:<url>`.
    pub resource: String,
}

enum Op {
    Read(PathBuf),
    List(PathBuf),
    Write(PathBuf, Vec<u8>),
    Delete(PathBuf),
    Get(http::Target),
    Post(http::Target, Vec<u8>),
}

enum Connector {
    Fs(fs::FsConnector),
    Http(HttpGrant, Arc<dyn Resolver>),
}

pub struct Broker {
    manifest: Manifest,
    connector: Connector,
    /// Set by [`Broker::open_guarded`]: the control-plane check at every effect.
    guard: Option<control::Guard>,
}

fn arg<'v>(args: &'v Value, name: &str) -> Result<&'v str, BrokerError> {
    let Value::Object(o) = args else {
        return Err(BrokerError::new(
            "bad_argument",
            "arguments are not an object",
        ));
    };
    match o.iter().find(|(k, _)| k == name).map(|(_, v)| v) {
        Some(Value::String(s)) => Ok(s),
        _ => Err(BrokerError::new(
            "bad_argument",
            format!("argument {name:?} must be a string"),
        )),
    }
}

impl Broker {
    /// Opens the connector for a verified manifest. A filesystem root that cannot be opened
    /// as a directory refuses.
    pub fn open(manifest: Manifest) -> Result<Broker, BrokerError> {
        let connector = match &manifest.grant {
            Grant::Fs(g) => Connector::Fs(fs::FsConnector::open(&g.root, g.max_bytes)?),
            Grant::Http(g) => Connector::Http(g.clone(), Arc::new(SystemResolver)),
        };
        Ok(Broker {
            manifest,
            connector,
            guard: None,
        })
    }

    /// [`Broker::open`] for a gateway: a filesystem grant whose root equals, contains or lies
    /// inside the control plane (`cp`, resolved now) is refused (`control_plane`), and every
    /// effect re-checks freshly resolved paths (CEE N2). An HTTP grant touches no files.
    pub fn open_guarded(manifest: Manifest, cp: &ControlPlane) -> Result<Broker, BrokerError> {
        let mut b = Broker::open(manifest)?;
        if let (Grant::Fs(g), Connector::Fs(c)) = (&b.manifest.grant, &b.connector) {
            // Checked against the identity of the handle just opened, not a path.
            b.guard = Some(control::Guard::new(cp, &g.root, c.root_id()?)?);
        }
        Ok(b)
    }

    /// Replaces the name resolver of an HTTP connector (no effect on a filesystem one).
    pub fn with_resolver(mut self, r: Arc<dyn Resolver>) -> Broker {
        if let Connector::Http(_, res) = &mut self.connector {
            *res = r;
        }
        self
    }

    /// An fs broker opened with [`Broker::open_guarded`], or an HTTP broker (touches no files).
    pub(crate) fn is_guarded(&self) -> bool {
        self.guard.is_some() || matches!(self.connector, Connector::Http(..))
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn prepare(&self, tool_name: &str, args: &Value) -> Result<(Plan, Op), BrokerError> {
        let tool = self.manifest.tools.get(tool_name).ok_or_else(|| {
            BrokerError::new("unknown_tool", "no connector manifest describes this tool")
        })?;
        let resource_arg = arg(args, &tool.resource_arg)?;
        let connector = &self.manifest.connector;
        let (resource, op) = match (&self.connector, tool.effect) {
            (Connector::Fs(_), effect) => {
                let rel = path::relative(resource_arg)?;
                if rel.as_os_str() == "." && tool.resource_type != ResourceType::Directory {
                    return Err(BrokerError::new("bad_path", "the root is not a file"));
                }
                let id = format!("fs:{connector}:{}", fs::display(&rel));
                let op = match (effect, tool.resource_type) {
                    (EffectKind::FsRead, ResourceType::Directory) => Op::List(rel),
                    (EffectKind::FsRead, _) => Op::Read(rel),
                    (EffectKind::FsWrite, _) => {
                        let name = tool.content_arg.as_deref().unwrap_or_default();
                        Op::Write(rel, arg(args, name)?.as_bytes().to_vec())
                    }
                    (EffectKind::FsDelete, _) => Op::Delete(rel),
                    _ => return Err(BrokerError::new("manifest", "effect does not fit")),
                };
                (id, op)
            }
            (Connector::Http(g, _), effect) => {
                let t = http::parse_url(resource_arg)?;
                http::check_origin(&t, g)?;
                let id = format!("http:{connector}:{}", t.resource());
                let op = match effect {
                    EffectKind::HttpGet => Op::Get(t),
                    EffectKind::HttpPost => {
                        let name = tool.body_arg.as_deref().unwrap_or_default();
                        Op::Post(t, arg(args, name)?.as_bytes().to_vec())
                    }
                    _ => return Err(BrokerError::new("manifest", "effect does not fit")),
                };
                (id, op)
            }
        };
        Ok((
            Plan {
                effect: tool.effect,
                resource,
            },
            op,
        ))
    }

    /// What `tool(args)` would do, checked against the manifest and grant, without doing it.
    pub fn plan(&self, tool: &str, args: &Value) -> Result<Plan, BrokerError> {
        self.prepare(tool, args).map(|(p, _)| p)
    }

    /// Runs the effect the PEP permitted: the signed tool with the bound payload.
    pub fn perform(&self, permit: Permit<'_>) -> Result<Output, BrokerError> {
        let (_, op) = self.prepare(permit.tool(), permit.payload())?;
        if let (Some(g), Connector::Fs(c)) = (&self.guard, &self.connector) {
            // The identity of the Dir handle this effect runs through.
            g.check(c.root_id()?)?;
        }
        match (op, &self.connector) {
            (Op::Read(p), Connector::Fs(c)) => c.read(&p),
            (Op::List(p), Connector::Fs(c)) => c.list(&p),
            (Op::Write(p, content), Connector::Fs(c)) => c.write(&p, &content),
            (Op::Delete(p), Connector::Fs(c)) => c.delete(&p),
            (Op::Get(t), Connector::Http(g, r)) => http::request(&t, None, g, r),
            (Op::Post(t, b), Connector::Http(g, r)) => http::request(&t, Some(&b), g, r),
            _ => Err(BrokerError::new(
                "manifest",
                "effect does not fit the connector",
            )),
        }
    }

    /// The only way to run an effect from outside: through the PEP with a one-time decision
    /// token bound to the exact action.
    pub fn execute<K, R, S, A>(
        &self,
        pep: &Pep<'_, K, R, S, A>,
        req: &Request<'_>,
    ) -> Result<Executed<Output, BrokerError>, Refusal>
    where
        K: KeyStore,
        R: RevocationSource,
        S: SpentStore,
        A: AuditSink,
    {
        pep.execute(req, |permit| self.perform(permit))
    }
}
