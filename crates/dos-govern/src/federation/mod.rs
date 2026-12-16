//! Federation (design/federation.md): constitution-hash handshake at the start of every
//! interaction, nested scopes that only tighten the rights floor, membership by individual
//! signed pledges, unilateral exit, export of an owner's data.

pub mod export;
pub mod handshake;
pub mod pledge;
pub mod scope;
