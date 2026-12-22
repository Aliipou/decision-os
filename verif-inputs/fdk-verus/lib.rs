// Verus harness for the legitimacy layer (status/refine-fdk.md). It mounts the SHIPPED product
// files byte-for-byte by #[path]; nothing else is verified. The specs and proofs are inside those
// files, behind cfg(verus_keep_ghost). `dos_core` is this crate itself, so the product's
// `use dos_core::verdict::Verdict` resolves to the mounted verdict.rs.
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
#![no_std]
#![allow(unused)]
extern crate alloc;
extern crate self as dos_core;

#[path = "../../crates/dos-core/src/verdict.rs"]
pub mod verdict;
#[path = "../../crates/dos-consent/src/error.rs"]
pub mod error;
#[path = "../../crates/dos-consent/src/legit.rs"]
pub mod legit;
