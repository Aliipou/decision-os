// LOCAL Verus harness (design/refine-pep.md). Mounts the SHIPPED files byte for byte:
// crates/dos-pep/src/gate.rs (code + specs) and code.rs (the refusal codes). Only dos-core is a
// stand-in (fake/dos_core.rs, three enums). CI runs Verus on the real dos-pep crate instead
// (verif/pep-refine/verus/verus_real.sh).
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
#![allow(unused)]
#![forbid(unsafe_code)]
#[path = "../../../crates/dos-pep/src/code.rs"]
mod code;
#[path = "../../../crates/dos-pep/src/gate.rs"]
mod gate;
