//! Verus / Kani entry point for the broker's pure decision core. The module below IS
//! crates/dos-broker/src/pure.rs (by path), so the proofs are about the code the broker runs.
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
#![forbid(unsafe_code)]

#[path = "../../../crates/dos-broker/src/pure.rs"]
pub mod pure;
