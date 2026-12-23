//! Test-only verification harness for the Decision OS spent stores and PEP
//! (verif/methods-ef; owner registry DOS-P01/A05, DOS-P02/A06).
//!
//! - [`spec`]: the sequential specification of a durable spent store with a high-water
//!   mark (`try_spend_at`, `purge_expired`, `high_water`), written from
//!   `dos_core::store::SpentStore`'s contract and design/pep-durable-clock.md.
//! - [`history`]: a concurrent-history recorder (invoke/return events on a logical clock
//!   for threads, wall-clock nanoseconds across processes) and a line format.
//! - [`checker`]: a Wing-Gong / Lowe (WGL, Porcupine-style) linearizability checker with
//!   memoisation, plus the direct "spent at most once" check.
//! - [`doubles`]: a correct in-memory model store (positive control) and a deliberately
//!   broken non-atomic check-then-set store (the checker must reject it).
//! - [`workload`]: random concurrent workloads (spend / purge / mark / restart) against
//!   the real `FileSpentStore` and `SqliteSpentStore` or the doubles.
//! - [`tla`]: trace validation against formal/persistence/SpentStoreDurable.tla (TLC).
//! - [`fixture`]: a signing kernel and trusted stores to drive the real `dos_pep::Pep`
//!   in the crash matrix.
//!
//! Not a shipped crate: it enables the `failpoints` feature of dos-store and dos-audit.
#![forbid(unsafe_code)]

pub mod checker;
pub mod doubles;
pub mod fixture;
pub mod history;
pub mod spec;
pub mod tla;
pub mod workload;
