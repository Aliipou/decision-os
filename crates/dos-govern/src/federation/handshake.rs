//! The bilateral handshake (J7-28, J1-19, J2-32). Each side sends a signed hello naming its
//! constitution hash and a fresh nonce; each side checks the other's. A different
//! constitution hash is refused, never negotiated. Both sides derive the same transcript
//! (the two hello digests in sorted order), and an interaction may begin only with a
//! completed transcript that no earlier interaction used.

use std::collections::{BTreeMap, BTreeSet};

use dos_core::canon::Value;
use dos_core::sign::{hex_decode_array, hex_encode};

use crate::GovError;
use crate::json::{self, check_safe, num, obj, s, unum};
use crate::sig::{GovDomain, PublicKey, Signer, sha256};

pub const FORMAT: &str = "dos-hello/v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub party: PublicKey,
    pub constitution: [u8; 32],
    pub scope: u64,
    /// SHA-256 of the sender's effective scope floor (informational; never negotiated).
    pub floor: [u8; 32],
    pub nonce: [u8; 32],
    pub time: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHello {
    pub hello: Hello,
    pub sig: [u8; 64],
}

impl Hello {
    pub fn to_value(&self) -> Value {
        obj(vec![
            ("constitution", s(&hex_encode(&self.constitution))),
            ("floor", s(&hex_encode(&self.floor))),
            ("format", s(FORMAT)),
            ("nonce", s(&hex_encode(&self.nonce))),
            ("party", s(&self.party.to_hex())),
            ("scope", unum(self.scope)),
            ("time", num(self.time)),
        ])
    }
    pub fn from_value(v: &Value) -> Result<Hello, GovError> {
        let o = json::object(
            v,
            &[
                "constitution",
                "floor",
                "format",
                "nonce",
                "party",
                "scope",
                "time",
            ],
            &[],
            "hello",
        )?;
        if o.str("format", "hello.format")? != FORMAT {
            return Err(GovError::WrongFormat);
        }
        Ok(Hello {
            party: PublicKey::from_hex(o.str("party", "hello.party")?)?,
            constitution: o.hex32("constitution", "hello.constitution")?,
            scope: o.u64("scope", "hello.scope")?,
            floor: o.hex32("floor", "hello.floor")?,
            nonce: o.hex32("nonce", "hello.nonce")?,
            time: o.i64("time", "hello.time")?,
        })
    }
    pub fn bytes(&self) -> Result<Vec<u8>, GovError> {
        check_safe(self.time, "hello.time")?;
        json::jcs(&self.to_value())
    }
    pub fn sign(self, key: &Signer) -> Result<SignedHello, GovError> {
        if key.public() != self.party {
            return Err(GovError::BadKey);
        }
        let sig = key.sign(GovDomain::Hello, &self.bytes()?);
        Ok(SignedHello { hello: self, sig })
    }
}

impl SignedHello {
    pub fn to_json(&self) -> Result<Vec<u8>, GovError> {
        json::jcs(&obj(vec![
            ("hello", self.hello.to_value()),
            ("sig", s(&hex_encode(&self.sig))),
        ]))
    }
    pub fn from_json(bytes: &[u8]) -> Result<SignedHello, GovError> {
        let v = json::parse(bytes)?;
        let o = json::object(&v, &["hello", "sig"], &[], "signed_hello")?;
        Ok(SignedHello {
            hello: Hello::from_value(o.req("hello", "signed_hello")?)?,
            sig: hex_decode_array::<64>(o.str("sig", "signed_hello")?)
                .map_err(|_| GovError::Malformed("signed_hello.sig"))?,
        })
    }
    fn digest(&self) -> Result<[u8; 32], GovError> {
        Ok(sha256(&self.to_json()?))
    }
}

/// The shared transcript: the same on both sides.
pub fn transcript(a: &SignedHello, b: &SignedHello) -> Result<[u8; 32], GovError> {
    let (x, y) = (a.digest()?, b.digest()?);
    let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
    let mut m = Vec::with_capacity(80);
    m.extend_from_slice(b"dos-handshake/v1\0");
    m.extend_from_slice(&lo);
    m.extend_from_slice(&hi);
    Ok(sha256(&m))
}

/// One party's handshake state.
pub struct Party {
    constitution: [u8; 32],
    max_skew: i64,
    /// Peer nonces accepted, with the time accepted; pruned after `2 * max_skew`.
    seen: BTreeMap<[u8; 32], i64>,
    completed: BTreeSet<[u8; 32]>,
    used: BTreeSet<[u8; 32]>,
}

impl Party {
    pub fn new(constitution: [u8; 32], max_skew: i64) -> Party {
        Party {
            constitution,
            max_skew: max_skew.max(0),
            seen: BTreeMap::new(),
            completed: BTreeSet::new(),
            used: BTreeSet::new(),
        }
    }

    /// Check the peer's hello against ours. Order: format and signature, self, constitution
    /// (ours and theirs), freshness, replay.
    pub fn accept(
        &mut self,
        mine: &SignedHello,
        peer: &SignedHello,
        now: i64,
    ) -> Result<[u8; 32], GovError> {
        let pb = peer.hello.bytes()?;
        peer.hello.party.verify(GovDomain::Hello, &pb, &peer.sig)?;
        if peer.hello.party == mine.hello.party {
            return Err(GovError::SelfHandshake);
        }
        if peer.hello.constitution != self.constitution
            || mine.hello.constitution != self.constitution
        {
            return Err(GovError::ConstitutionMismatch);
        }
        let skew = now.checked_sub(peer.hello.time).map(i64::unsigned_abs);
        if skew.is_none_or(|d| d > self.max_skew.unsigned_abs()) {
            return Err(GovError::Stale);
        }
        let horizon = now.saturating_sub(self.max_skew.saturating_mul(2));
        self.seen.retain(|_, t| *t >= horizon);
        if peer.hello.nonce == mine.hello.nonce || self.seen.contains_key(&peer.hello.nonce) {
            return Err(GovError::Replay);
        }
        self.seen.insert(peer.hello.nonce, now);
        let t = transcript(mine, peer)?;
        self.completed.insert(t);
        Ok(t)
    }

    /// Begin an interaction under a transcript: once, and only after the handshake.
    pub fn begin(&mut self, t: &[u8; 32]) -> Result<(), GovError> {
        if !self.completed.contains(t) {
            return Err(GovError::NoHandshake);
        }
        if !self.used.insert(*t) {
            return Err(GovError::HandshakeReused);
        }
        Ok(())
    }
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

    const C: [u8; 32] = [0xc0; 32];
    fn hello(k: &Signer, c: [u8; 32], nonce: u8, time: i64) -> SignedHello {
        Hello {
            party: k.public(),
            constitution: c,
            scope: 1,
            floor: [0; 32],
            nonce: [nonce; 32],
            time,
        }
        .sign(k)
        .unwrap()
    }

    #[test]
    fn bilateral_same_transcript_then_one_interaction() {
        let (ka, kb) = (Signer::from_secret(&[1; 32]), Signer::from_secret(&[2; 32]));
        let (ha, hb) = (hello(&ka, C, 1, 100), hello(&kb, C, 2, 101));
        let (mut a, mut b) = (Party::new(C, 30), Party::new(C, 30));
        let ta = a.accept(&ha, &hb, 102).unwrap();
        let tb = b.accept(&hb, &ha, 102).unwrap();
        assert_eq!(ta, tb);
        assert_eq!(a.begin(&ta), Ok(()));
        assert_eq!(a.begin(&ta), Err(GovError::HandshakeReused));
        assert_eq!(a.begin(&[9; 32]), Err(GovError::NoHandshake));
    }

    #[test]
    fn refusals() {
        let (ka, kb) = (Signer::from_secret(&[1; 32]), Signer::from_secret(&[2; 32]));
        let ha = hello(&ka, C, 1, 100);
        let mut a = Party::new(C, 30);
        assert_eq!(
            a.accept(&ha, &hello(&kb, [0xc1; 32], 2, 100), 100),
            Err(GovError::ConstitutionMismatch)
        );
        // our own hello naming another constitution also refuses
        assert_eq!(
            a.accept(&hello(&ka, [0xc1; 32], 1, 100), &hello(&kb, C, 3, 100), 100),
            Err(GovError::ConstitutionMismatch)
        );
        assert_eq!(
            a.accept(&ha, &hello(&ka, C, 4, 100), 100),
            Err(GovError::SelfHandshake)
        );
        assert_eq!(
            a.accept(&ha, &hello(&kb, C, 5, 10), 100),
            Err(GovError::Stale)
        );
        assert_eq!(
            a.accept(&ha, &hello(&kb, C, 1, 100), 100),
            Err(GovError::Replay)
        );
        let mut forged = hello(&kb, C, 6, 100);
        forged.hello.constitution = C;
        forged.hello.scope = 2;
        assert_eq!(a.accept(&ha, &forged, 100), Err(GovError::BadSignature));
        assert!(a.accept(&ha, &hello(&kb, C, 7, 100), 100).is_ok());
        assert_eq!(
            a.accept(&ha, &hello(&kb, C, 7, 100), 100),
            Err(GovError::Replay)
        );
        let far = crate::json::MAX_SAFE;
        assert_eq!(
            a.accept(&ha, &hello(&kb, C, 8, -far), far),
            Err(GovError::Stale)
        );
        assert_eq!(
            a.accept(&ha, &hello(&kb, C, 8, 100), i64::MIN),
            Err(GovError::Stale)
        );
    }

    #[test]
    fn wire_round_trip() {
        let k = Signer::from_secret(&[1; 32]);
        let h = hello(&k, C, 1, 100);
        assert_eq!(SignedHello::from_json(&h.to_json().unwrap()).unwrap(), h);
    }
}
