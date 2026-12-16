//! Which anchor a log uses, and the production rule (ESCALATION.md E10, E-A1).
//!
//! Environment (read by `FileSink::open` and the CLI):
//! - `DOS_AUDIT_MODE`: `dev` (default) or `production`. Production refuses to start with only
//!   the file anchor.
//! - `DOS_AUDIT_ANCHOR_URL`: `http://host[:port]/path` of the external anchor object.
//! - `DOS_AUDIT_LOG_ID`: the log identity signed into every external head (default: the URL).
//! - `DOS_AUDIT_ANCHOR_TOKEN`: optional bearer token for the anchor store.
//! - `DOS_AUDIT_ANCHOR_ALLOW_REMOTE_HTTP=1`: allow plain HTTP to a non-loopback host.

use std::fmt;
use std::path::Path;

use dos_core::sign::SigningKey;
use dos_core::store::KeyStore;

use crate::anchor::{AnchorSink, FileAnchor, Head};
use crate::verify::{VerifyError, VerifyErrorKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditMode {
    Dev,
    Production,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Production mode with no external anchor.
    FileOnlyInProduction,
    UnknownMode,
    BadUrl(&'static str),
    /// An anchor URL in a build without the `remote-anchor` feature.
    RemoteNotBuilt,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::FileOnlyInProduction => f.write_str(
                "DOS_AUDIT_MODE=production refuses to start with only the file anchor: set DOS_AUDIT_ANCHOR_URL to an external anchor",
            ),
            ConfigError::UnknownMode => {
                f.write_str("DOS_AUDIT_MODE must be `dev` or `production`")
            }
            ConfigError::BadUrl(why) => write!(f, "bad audit anchor URL: {why}"),
            ConfigError::RemoteNotBuilt => {
                f.write_str("this build has no remote anchor (feature `remote-anchor`)")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// A parsed `http://host[:port]/path` anchor URL.
#[derive(Clone, PartialEq, Eq)]
pub struct AnchorUrl {
    pub(crate) text: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
}

impl fmt::Debug for AnchorUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

fn is_loopback(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host == "[::1]" {
        return true;
    }
    host.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|a| a.is_loopback())
}

impl AnchorUrl {
    /// Plain HTTP only (no TLS client is built in: run a TLS-terminating sidecar on loopback
    /// or plug in a TLS `HttpTransport`). A non-loopback host needs `allow_remote_http`,
    /// because a man in the middle could replay an old signed head.
    pub fn parse(text: &str, allow_remote_http: bool) -> Result<AnchorUrl, ConfigError> {
        if text.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'#') {
            return Err(ConfigError::BadUrl("whitespace, control or fragment"));
        }
        if text.starts_with("https://") {
            return Err(ConfigError::BadUrl(
                "https is not built in; use a TLS sidecar on loopback",
            ));
        }
        let rest = text
            .strip_prefix("http://")
            .ok_or(ConfigError::BadUrl("must start with http://"))?;
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(ConfigError::BadUrl("missing host or has user info"));
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .ok_or(ConfigError::BadUrl("bad IPv6 host"))?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| ConfigError::BadUrl("bad port"))?,
                None if after.is_empty() => 80,
                None => return Err(ConfigError::BadUrl("bad IPv6 host")),
            };
            (format!("[{h}]"), port)
        } else {
            match authority.split_once(':') {
                Some((h, p)) => (
                    h.to_string(),
                    p.parse().map_err(|_| ConfigError::BadUrl("bad port"))?,
                ),
                None => (authority.to_string(), 80),
            }
        };
        if host.is_empty() || port == 0 {
            return Err(ConfigError::BadUrl("missing host or port 0"));
        }
        if !allow_remote_http && !is_loopback(&host) {
            return Err(ConfigError::BadUrl(
                "plain http to a non-loopback host needs DOS_AUDIT_ANCHOR_ALLOW_REMOTE_HTTP=1",
            ));
        }
        Ok(AnchorUrl {
            text: text.to_string(),
            host,
            port,
            path: path.to_string(),
        })
    }
}

/// The anchor configuration of one log.
#[derive(Clone, PartialEq, Eq)]
pub struct AnchorConfig {
    pub mode: AuditMode,
    remote: Option<AnchorUrl>,
    log_id: Option<String>,
    token: Option<String>,
}

impl fmt::Debug for AnchorConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnchorConfig")
            .field("mode", &self.mode)
            .field("remote", &self.remote)
            .field("log_id", &self.log_id)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Default for AnchorConfig {
    fn default() -> Self {
        AnchorConfig {
            mode: AuditMode::Dev,
            remote: None,
            log_id: None,
            token: None,
        }
    }
}

impl AnchorConfig {
    /// From the process environment (see the module documentation).
    pub fn from_env() -> Result<AnchorConfig, ConfigError> {
        AnchorConfig::from_vars(|k| std::env::var(k).ok())
    }

    /// From a variable lookup (the environment, or a test's map).
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<AnchorConfig, ConfigError> {
        let mode = match get("DOS_AUDIT_MODE").as_deref() {
            None => AuditMode::Dev,
            Some("dev") => AuditMode::Dev,
            Some("production") => AuditMode::Production,
            Some(_) => return Err(ConfigError::UnknownMode),
        };
        let allow = get("DOS_AUDIT_ANCHOR_ALLOW_REMOTE_HTTP").as_deref() == Some("1");
        let remote = match get("DOS_AUDIT_ANCHOR_URL") {
            Some(u) => Some(AnchorUrl::parse(&u, allow)?),
            None => None,
        };
        let log_id = get("DOS_AUDIT_LOG_ID");
        if log_id.as_deref() == Some("") {
            return Err(ConfigError::BadUrl("empty DOS_AUDIT_LOG_ID"));
        }
        Ok(AnchorConfig {
            mode,
            remote,
            log_id,
            token: get("DOS_AUDIT_ANCHOR_TOKEN"),
        })
    }

    /// A dev config with this remote anchor (for callers that take flags, not the env).
    pub fn with_remote(mut self, url: AnchorUrl, log_id: Option<String>) -> AnchorConfig {
        self.remote = Some(url);
        self.log_id = log_id;
        self
    }

    pub fn has_external(&self) -> bool {
        self.remote.is_some()
    }

    /// The log identity signed into external heads: `DOS_AUDIT_LOG_ID` or the URL.
    pub fn log_id(&self) -> Option<&str> {
        self.log_id
            .as_deref()
            .or(self.remote.as_ref().map(|u| u.text.as_str()))
    }

    /// Refuses a configuration that must not start.
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.mode == AuditMode::Production && !self.has_external() {
            return Err(ConfigError::FileOnlyInProduction);
        }
        if self.remote.is_some() && !cfg!(feature = "remote-anchor") {
            return Err(ConfigError::RemoteNotBuilt);
        }
        Ok(())
    }

    /// The anchor for the log whose file anchor would be `file_anchor`: the file alone in
    /// dev, or the external anchor with the file as a best-effort mirror.
    pub fn build(
        &self,
        file_anchor: &Path,
        secret: &[u8; 32],
    ) -> Result<Box<dyn AnchorSink>, ConfigError> {
        self.check()?;
        match &self.remote {
            None => Ok(Box::new(FileAnchor::new(
                file_anchor,
                SigningKey::from_bytes(secret),
            ))),
            Some(url) => self.build_remote(url, file_anchor, secret),
        }
    }

    #[cfg(feature = "remote-anchor")]
    fn build_remote(
        &self,
        url: &AnchorUrl,
        file_anchor: &Path,
        secret: &[u8; 32],
    ) -> Result<Box<dyn AnchorSink>, ConfigError> {
        let log_id = self.log_id().unwrap_or(&url.text).to_string();
        let remote = crate::remote::RemoteAnchor::new(
            url.clone(),
            log_id,
            SigningKey::from_bytes(secret),
            self.token.clone(),
        );
        let mirror = FileAnchor::mirror(file_anchor, SigningKey::from_bytes(secret));
        Ok(Box::new(crate::anchor::MirroredAnchor::new(
            Box::new(remote),
            vec![Box::new(mirror)],
        )))
    }

    #[cfg(not(feature = "remote-anchor"))]
    fn build_remote(
        &self,
        _url: &AnchorUrl,
        _file_anchor: &Path,
        _secret: &[u8; 32],
    ) -> Result<Box<dyn AnchorSink>, ConfigError> {
        Err(ConfigError::RemoteNotBuilt)
    }
}

/// Reads the head held by the configured external anchor, verified with `keys`.
/// `Ok(None)`: the anchor holds no head yet. No external anchor configured, unreachable,
/// or a bad answer: an error (never a fallback to the file anchor).
pub fn read_external_head(
    cfg: &AnchorConfig,
    keys: &dyn KeyStore,
    now_unix_ms: i64,
) -> Result<Option<Head>, VerifyError> {
    let missing = VerifyError {
        line: None,
        kind: VerifyErrorKind::AnchorMissing,
    };
    let Some(url) = &cfg.remote else {
        return Err(missing);
    };
    read_remote(cfg, url, keys, now_unix_ms)
}

#[cfg(feature = "remote-anchor")]
fn read_remote(
    cfg: &AnchorConfig,
    url: &AnchorUrl,
    keys: &dyn KeyStore,
    now_unix_ms: i64,
) -> Result<Option<Head>, VerifyError> {
    let log_id = cfg.log_id().unwrap_or(&url.text);
    crate::remote::read_head(url, cfg.token.as_deref(), keys, now_unix_ms, log_id)
}

#[cfg(not(feature = "remote-anchor"))]
fn read_remote(
    _cfg: &AnchorConfig,
    _url: &AnchorUrl,
    _keys: &dyn KeyStore,
    _now_unix_ms: i64,
) -> Result<Option<Head>, VerifyError> {
    Err(VerifyError {
        line: None,
        kind: VerifyErrorKind::Io,
    })
}
