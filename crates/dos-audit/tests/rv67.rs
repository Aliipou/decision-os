//! Review rv67: probes of the ported E10 anchor code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use dos_audit::{AnchorSink, FileSink, Head};
use dos_core::store::{AuditSink, StoreError};

#[derive(Default)]
struct Store {
    held: Option<Head>,
    in_flight: Option<Head>,
    puts: u32,
}

/// An object store that refuses a seq not greater than the one it holds (as
/// design/e10-audit.md requires), and whose second PUT times out at the client but is
/// applied a little later.
struct Late(Arc<Mutex<Store>>);

impl AnchorSink for Late {
    fn publish(&self, head: &Head) -> Result<(), StoreError> {
        let mut s = self.0.lock().unwrap();
        s.puts += 1;
        if s.puts == 2 {
            s.in_flight = Some(head.clone());
            return Err(StoreError::Unavailable);
        }
        if let Some(h) = s.in_flight.take() {
            s.held = Some(h);
        }
        if s.held.as_ref().is_some_and(|h| head.seq <= h.seq) {
            return Err(StoreError::Unavailable);
        }
        s.held = Some(head.clone());
        Ok(())
    }

    fn latest(&self) -> Result<Option<Head>, StoreError> {
        Ok(self.0.lock().unwrap().held.clone())
    }
}

/// design/e10-audit.md "Why no lockout: if the remote stored the head, the pending copy is
/// there". The next failed append overwrites that copy.
#[test]
fn a_late_applied_put_does_not_lock_the_log_forever() {
    let dir = std::env::temp_dir().join(format!("dos-rv67-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Arc::new(Mutex::new(Store::default()));
    let sink = FileSink::open_with_anchor(
        dir.join("a.log"),
        &[7; 32],
        Some(Box::new(Late(store.clone()))),
    )
    .unwrap();
    sink.append(br#"{"n":0}"#).unwrap();
    assert!(sink.append(br#"{"n":1}"#).is_err(), "PUT times out");
    assert!(sink.append(br#"{"n":2}"#).is_err(), "store refuses the same seq");
    for n in 3..6 {
        let r = sink.append(format!("{{\"n\":{n}}}").as_bytes());
        if r.is_ok() {
            return;
        }
    }
    panic!("RV67-1: every later append is refused; the anchored entry was overwritten in <log>.pending");
}
