//! Decision OS audit log. Design: `design/audit.md`.
//!
//! One file, one JSON object per line, each line the JCS bytes of the entry. Entry
//! `n` carries `seq`, `prev_hash` (the previous `entry_hash`, 64 zeros for the first),
//! `kid`, `sig` and `entry_hash`. The hash and the line are over JCS; the chain rule
//! is the Python oracle's (hash of every field except `entry_hash`), so each side can
//! verify the other's log (see `VerifyOptions::python_compat`).

// Verus only (`cfg(verus_keep_ghost)` is set by the Verus driver, never by cargo): the chain specs.
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]

mod anchor;
mod chain;
#[cfg(test)]
mod chain_equiv;
pub mod cli;
mod entry;
#[cfg(kani)]
mod kani_proofs;
mod sink;
mod verify;

pub use anchor::{Anchor, FileAnchor, Head, read_anchor_file};
pub use entry::GENESIS;
pub use sink::FileSink;
pub use verify::{
    Verified, VerifyError, VerifyErrorKind, VerifyOptions, verify_bytes, verify_file,
    verify_file_locked, verify_file_with_anchor_file, verify_file_with_anchor_file_locked,
};
