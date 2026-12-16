//! Transparency-log anchor (Rekor-style). ESCALATION.md E10, E-A1; design/e10-audit.md.
//!
//! Only the client shape exists here: a real Rekor (or other) client implements
//! [`TlogClient`]. Integration with a real service has NOT been built or run; the tests use
//! a mock.

use dos_core::sign::SigningKey;
use dos_core::store::StoreError;

use crate::anchor::{AnchorSink, Head, own_key, parse_named_head, signed_named_head};

/// What the anchor needs from an append-only transparency log: upload an entry, find the
/// entries indexed under a signer, fetch one. Rekor's upload, index search and get by UUID
/// have this shape.
pub trait TlogClient: Send + Sync {
    /// Submits `body` (a signed head line) and returns the entry id.
    fn upload(&self, body: &[u8]) -> Result<String, StoreError>;
    /// Ids of every entry indexed under the signer `kid` (hex key id).
    fn search(&self, kid: &str) -> Result<Vec<String>, StoreError>;
    /// The body of one entry.
    fn get(&self, id: &str) -> Result<Vec<u8>, StoreError>;
}

/// Publishes every head of one log (`log_id`) to a transparency log. `latest` is the
/// highest seq among entries that verify for this key and log id; entries of other logs,
/// other keys and junk are skipped, and two different hashes at the highest seq are a fork
/// (error). A replayed old head can never lower the result: the log is append-only.
pub struct TlogAnchor<C: TlogClient> {
    client: C,
    log_id: String,
    key: SigningKey,
}

impl<C: TlogClient> TlogAnchor<C> {
    pub fn new(client: C, log_id: impl Into<String>, key: SigningKey) -> Self {
        TlogAnchor {
            client,
            log_id: log_id.into(),
            key,
        }
    }
}

impl<C: TlogClient> AnchorSink for TlogAnchor<C> {
    fn publish(&self, head: &Head) -> Result<(), StoreError> {
        let body = signed_named_head(&self.key, &self.log_id, head)?;
        self.client.upload(&body).map(|_| ())
    }

    fn latest(&self) -> Result<Option<Head>, StoreError> {
        let keys = own_key(&self.key);
        let mut best: Option<Head> = None;
        let mut forked = false;
        for id in self.client.search(&self.key.kid().to_hex())? {
            let body = self.client.get(&id)?;
            let Ok(h) = parse_named_head(&body, &keys, 0, &self.log_id) else {
                continue;
            };
            match &best {
                Some(b) if h.seq < b.seq => {}
                Some(b) if h.seq == b.seq => forked |= h.entry_hash != b.entry_hash,
                _ => {
                    forked = false;
                    best = Some(h);
                }
            }
        }
        if forked {
            return Err(StoreError::Unavailable);
        }
        Ok(best)
    }
}
