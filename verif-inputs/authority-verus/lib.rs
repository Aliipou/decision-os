// Verus harness for the authority attenuation core (status/refine-authority.md). It mounts the
// SHIPPED product file byte-for-byte by #[path]; nothing else is verified. The specs and proofs
// are inside that file, behind cfg(verus_keep_ghost).
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
#![no_std]
#![allow(unused)]
extern crate alloc;

#[path = "../../crates/dos-authority/src/attn.rs"]
pub mod attn;
