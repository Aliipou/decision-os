//! Decision OS audit log. Design: `design/audit.md`, anchors and migration:
//! `design/e10-audit.md`; write-ahead check, payload minimisation, disclosure, remedies,
//! victim-only closure and UNKNOWN => DEFER: `design/audit-wal.md`.
//!
//! One file, one JSON object per line, each line the JCS bytes of the entry. Entry
//! `n` carries `seq`, `prev_hash` (the previous `entry_hash`, 64 zeros for the first),
//! `kid`, `sig` and `entry_hash`. The hash and the line are over JCS; the chain rule
//! is the Python oracle's (hash of every field except `entry_hash`), so each side can
//! verify the other's log (see `VerifyOptions::python_compat`).

mod anchor;
mod claim;
pub mod cli;
mod config;
mod disclose;
mod entry;
mod import;
pub mod judge;
pub mod merkle;
mod payload;
mod record;
mod remedy;
#[cfg(feature = "remote-anchor")]
mod remote;
mod sink;
mod tlog;
mod verify;
mod wal;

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
    verify_file_with_anchor_file,
};
pub use claim::ClaimError;
pub use disclose::{
    DisclosedItem, Disclosure, DisclosureError, ForkEvidence, LogTree, Replica, ReplicaError,
    TreeHead,
};
pub use payload::{
    MAX_PAYLOAD_BYTES, Payload, PayloadError, PayloadStore, payload_commitment,
    redaction_is_authorised, sign_redaction,
};
pub use record::{LogEntry, VerifiedLog, read_verified};
pub use remedy::{
    IncidentStatus, Ledger, LedgerError, incident_close_entry, incident_open_entry, remedy_entry,
    reversal_entry, sign_incident_close,
};
pub use wal::{WalReport, WalViolation, check_write_ahead};
