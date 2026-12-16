//! Hard-stop alerts (J6-02). Every hard stop (floor effect, irreparable effect without
//! prior explicit consent) emits its own alert with a fresh sequence number. There is no
//! deduplication, aggregation, sampling or rate limit anywhere on this path: "if it becomes
//! routine" is exactly the failure this prevents. A sink that fails does not change the
//! verdict (it is already DENY); the failure is reported in the outcome so the caller can
//! surface it.

use alloc::string::String;
use alloc::vec::Vec;
use std::sync::Mutex;

/// Why the floor stopped hard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardStop {
    /// The effect is on the unwaivable floor.
    Floor,
    /// Irreparable effect without prior explicit consent of every affected person.
    IrreparableWithoutConsent,
}

impl HardStop {
    pub fn as_str(self) -> &'static str {
        match self {
            HardStop::Floor => "floor",
            HardStop::IrreparableWithoutConsent => "irreparable_without_consent",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardStopAlert {
    /// Strictly increasing per floor instance; never reused, never skipped on success.
    pub seq: u64,
    pub at_ms: i64,
    pub kind: HardStop,
    /// `server/tool`.
    pub effect: String,
    pub principal: String,
    pub actor: String,
    pub action_fp: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertError {
    Unavailable,
}

/// Where hard-stop alerts go. Implementations must deliver every alert; they must not
/// deduplicate, coalesce or rate limit (spec/floor.md section 5).
pub trait AlertSink {
    fn emit(&self, alert: &HardStopAlert) -> Result<(), AlertError>;
}

/// In-memory sink: keeps every alert. For tests and for embedding behind a durable sink.
#[derive(Default)]
pub struct MemoryAlerts {
    alerts: Mutex<Vec<HardStopAlert>>,
}

impl MemoryAlerts {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every alert so far, in emission order. A poisoned lock yields what it holds.
    pub fn all(&self) -> Vec<HardStopAlert> {
        match self.alerts.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }
}

impl AlertSink for MemoryAlerts {
    fn emit(&self, alert: &HardStopAlert) -> Result<(), AlertError> {
        match self.alerts.lock() {
            Ok(mut g) => {
                g.push(alert.clone());
                Ok(())
            }
            Err(_) => Err(AlertError::Unavailable),
        }
    }
}
