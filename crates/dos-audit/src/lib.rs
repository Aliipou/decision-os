//! Decision OS audit log. Design: `design/audit.md`, anchors and migration:
//! `design/e10-audit.md`.
//!
//! One file, one JSON object per line, each line the JCS bytes of the entry. Entry
//! `n` carries `seq`, `prev_hash` (the previous `entry_hash`, 64 zeros for the first),
//! `kid`, `sig` and `entry_hash`. The hash and the line are over JCS; the chain rule
//! is the Python oracle's (hash of every field except `entry_hash`), so each side can
//! verify the other's log (see `VerifyOptions::python_compat`).

mod anchor;
pub mod cli;
mod config;
mod entry;
mod import;
#[cfg(feature = "remote-anchor")]
mod remote;
mod sink;
mod tlog;
mod verify;

/// The old name of [`AnchorSink`].
pub use anchor::AnchorSink as Anchor;
pub use anchor::{
    AnchorSink, FileAnchor, Head, MirroredAnchor, parse_named_head, read_anchor_file,
    signed_named_head,
};
pub use config::{AnchorConfig, AnchorUrl, AuditMode, ConfigError, read_external_head};
pub use entry::GENESIS;
pub use import::{
    ImportManifest, MigrateError, manifest_path, migrate_oracle_log, read_import_manifest,
    sign_import_manifest,
};
#[cfg(feature = "remote-anchor")]
pub use remote::RemoteAnchor;
pub use sink::FileSink;
pub use tlog::{TlogAnchor, TlogClient};
pub use verify::{
    Verified, VerifyError, VerifyErrorKind, VerifyOptions, verify_bytes, verify_file,
    verify_file_locked, verify_file_with_anchor_file, verify_file_with_anchor_file_locked,
};
