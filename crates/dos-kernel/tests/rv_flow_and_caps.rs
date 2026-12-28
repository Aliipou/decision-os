//! Red-team (workstream D): object identity aliases defeat the flow guard, and zero-amount
//! calls fill the cap ledger until legitimate calls are refused.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use dos_core::canon::{Value, parse_strict};
use dos_kernel::budget::{AggregateCaps, CapRule, Measure, MemoryLedger, Scope};
use dos_kernel::isolation::{Access, FlowGuard, MemoryFlowLedger, objects_of};

fn v(s: &str) -> Value {
    parse_strict(s.as_bytes()).unwrap()
}

#[test]
fn path_aliases_name_the_same_object() {
    for alias in ["/tmp/./drop", "/tmp//drop", "/tmp/x/../drop"] {
        let g = FlowGuard::new(MemoryFlowLedger::default(), None);
        let w = objects_of("fs", &v(r#"{"path":"/tmp/drop","content":"s"}"#));
        g.check("agent:a", Access::Write, &w, 1).unwrap();
        let r = objects_of("fs", &v(&format!(r#"{{"path":"{alias}"}}"#)));
        assert!(
            g.check("agent:b", Access::Read, &r, 1).is_err(),
            "agent:b read /tmp/drop through the alias {alias:?} with no owner grant"
        );
    }
}

#[test]
fn zero_amount_calls_do_not_lock_out_real_calls() {
    let caps = AggregateCaps::new(
        vec![CapRule {
            capability_prefix: "tool:bank/".into(),
            scope: Scope::All,
            measure: Measure::Amount("amount".into()),
            limit: 10,
            window_ms: 1_000_000,
        }],
        MemoryLedger::default(),
    )
    .unwrap();
    let zero = v(r#"{"amount":0}"#);
    for _ in 0..70_000 {
        let _ = caps.charge("agent:evil", "tool:bank/pay", &zero, 5);
    }
    // The window sum is still 0, so a call of 1 is within the limit of 10.
    let r = caps.charge("agent:good", "tool:bank/pay", &v(r#"{"amount":1}"#), 6);
    assert!(r.is_ok(), "legitimate call refused after zero-amount flood: {r:?}");
}
