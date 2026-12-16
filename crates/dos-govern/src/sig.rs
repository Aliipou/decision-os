//! Signatures for governance records.
//!
//! The signed message is `"decision-os/v1/gov-" || tag || 0x00 || payload`. No `dos-core`
//! domain tag starts with `gov-` and none contains `0x00`, so a governance signature never
//! verifies as a decision, capability, revocation, consent or audit-head signature, and the
//! reverse. Keys pass `dos-core`'s checks (canonical, not small order) and signatures its
//! canonical-`S` check; verification is `verify_strict` only.

use dos_core::sign::{
    Signature as CoreSignature, VerifyingKey as CoreKey, hex_decode_array, hex_encode,
};
use ed25519_dalek::Signer as _;
use sha2::{Digest, Sha256};

use crate::GovError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovDomain {
    Amendment,
    Witness,
    Ballot,
    Release,
    Hello,
    Pledge,
    Exit,
    Export,
}

impl GovDomain {
    pub fn tag(self) -> &'static str {
        match self {
            GovDomain::Amendment => "amendment",
            GovDomain::Witness => "witness",
            GovDomain::Ballot => "ballot",
            GovDomain::Release => "release",
            GovDomain::Hello => "hello",
            GovDomain::Pledge => "pledge",
            GovDomain::Exit => "exit",
            GovDomain::Export => "export",
        }
    }
}

pub fn message(domain: GovDomain, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(24 + payload.len());
    m.extend_from_slice(b"decision-os/v1/gov-");
    m.extend_from_slice(domain.tag().as_bytes());
    m.push(0);
    m.extend_from_slice(payload);
    m
}

/// A public key that passed every check of `spec/sign.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    pub fn from_bytes(b: &[u8; 32]) -> Result<PublicKey, GovError> {
        CoreKey::from_bytes(b).map_err(|_| GovError::BadKey)?;
        Ok(PublicKey(*b))
    }
    pub fn from_hex(s: &str) -> Result<PublicKey, GovError> {
        PublicKey::from_bytes(&hex_decode_array::<32>(s).map_err(|_| GovError::BadKey)?)
    }
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }
    pub fn verify(
        &self,
        domain: GovDomain,
        payload: &[u8],
        sig: &[u8; 64],
    ) -> Result<(), GovError> {
        // canonical S (dos-core), then strict verification
        CoreSignature::from_bytes(sig).map_err(|_| GovError::BadSignature)?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&self.0).map_err(|_| GovError::BadKey)?;
        let s = ed25519_dalek::Signature::from_bytes(sig);
        vk.verify_strict(&message(domain, payload), &s)
            .map_err(|_| GovError::BadSignature)
    }
    pub fn verify_hex(&self, domain: GovDomain, payload: &[u8], sig: &str) -> Result<(), GovError> {
        let sig = hex_decode_array::<64>(sig).map_err(|_| GovError::BadSignature)?;
        self.verify(domain, payload, &sig)
    }
}

/// A signing key. Built from caller-supplied secret bytes; zeroized on drop.
pub struct Signer(ed25519_dalek::SigningKey);

impl Signer {
    pub fn from_secret(secret: &[u8; 32]) -> Signer {
        Signer(ed25519_dalek::SigningKey::from_bytes(secret))
    }
    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.verifying_key().to_bytes())
    }
    pub fn sign(&self, domain: GovDomain, payload: &[u8]) -> [u8; 64] {
        self.0.sign(&message(domain, payload)).to_bytes()
    }
    pub fn sign_hex(&self, domain: GovDomain, payload: &[u8]) -> String {
        hex_encode(&self.sign(domain, payload))
    }
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&sha256(bytes))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    #[test]
    fn domains_do_not_cross() {
        let k = Signer::from_secret(&[7; 32]);
        let s = k.sign(GovDomain::Pledge, b"x");
        assert!(k.public().verify(GovDomain::Pledge, b"x", &s).is_ok());
        assert_eq!(
            k.public().verify(GovDomain::Exit, b"x", &s),
            Err(GovError::BadSignature)
        );
        assert_eq!(
            k.public().verify(GovDomain::Pledge, b"y", &s),
            Err(GovError::BadSignature)
        );
    }

    #[test]
    fn not_a_core_domain_message() {
        for d in dos_core::sign::Domain::ALL {
            let core = dos_core::sign::signed_message(d, b"p");
            for g in [GovDomain::Amendment, GovDomain::Hello, GovDomain::Export] {
                assert_ne!(core, message(g, b"p"));
            }
        }
    }

    #[test]
    fn weak_key_refused() {
        assert_eq!(PublicKey::from_bytes(&[0; 32]), Err(GovError::BadKey));
        let mut one = [0u8; 32];
        one[0] = 1; // identity point: small order
        assert_eq!(PublicKey::from_bytes(&one), Err(GovError::BadKey));
    }

    #[test]
    fn non_canonical_s_refused() {
        let k = Signer::from_secret(&[9; 32]);
        let mut s = k.sign(GovDomain::Hello, b"m");
        s[63] |= 0xf0;
        assert_eq!(
            k.public().verify(GovDomain::Hello, b"m", &s),
            Err(GovError::BadSignature)
        );
    }
}
