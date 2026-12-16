//! The constitution hash: SHA-256 over the entrenched lock (see scripts/entrenched_gate.py),
//! pinned in `formal/core-v2/CONSTITUTION` and embedded here at build time. One spec, one
//! trusted computing base, one hash; never one authority.

use dos_core::sign::hex_decode_array;

use crate::GovError;

const PINNED: &str = include_str!("../../../formal/core-v2/CONSTITUTION");

pub fn pinned() -> Result<[u8; 32], GovError> {
    hex_decode_array::<32>(PINNED.trim()).map_err(|_| GovError::Malformed("CONSTITUTION"))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    #[test]
    fn pinned_hash_parses() {
        assert!(super::pinned().is_ok());
    }
}
