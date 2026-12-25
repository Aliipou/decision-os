//! `Kernel::decide` against its Lean model `StackClosed.mint` (`formal/stack/Closed.lean.in`).
//!
//! `StackClosed.kernel_closed` discharges the kernel obligation of the top theorem for `mint`.
//! This test compares the shipped function with it on every authority verdict, every legitimacy
//! verdict, every list of up to two further verdicts and every time at a boundary: 5425 rows
//! computed by Lean. Longer lists add nothing new: the verdict is a fold of the five-element
//! meet, which the rows cover completely. The table comes from `verif/closed-refine/gen.sh`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_core::canon::{Value, parse_strict};
use dos_core::sign::SigningKey;
use dos_core::verdict::{Verdict, parse};
use dos_kernel::{ActionBuilder, Decided, Kernel, Proposal, Target};

fn member<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    let Value::Object(m) = v else {
        panic!("not an object")
    };
    m.iter().find(|(n, _)| n == k).map(|(_, v)| v)
}

fn string(v: Option<&Value>) -> &str {
    match v {
        Some(Value::String(s)) => s,
        other => panic!("{other:?}"),
    }
}

#[test]
fn decide_equals_the_model() {
    let kernel = Kernel::new(SigningKey::from_bytes(&[9u8; 32]));
    let action = ActionBuilder::build(
        &Proposal {
            target: Target::Tool {
                server: "cloud",
                tool: "volume_delete",
            },
            actor: "agent",
            purpose: "",
            labels: &[],
            payload: parse_strict(br#"{"volume":"prod"}"#).unwrap(),
        },
        &[7u8; 16],
    )
    .unwrap();
    let (mut rows, mut minted) = (0, 0);
    for line in include_str!("lean/mint.tsv").lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let [authority, legit, extra, now, verdict, exp] = f[..] else {
            panic!("{line}")
        };
        let mut evaluators: Vec<Verdict> = vec![parse(authority), parse(legit)];
        evaluators.extend(extra.split(',').filter(|s| !s.is_empty()).map(parse));
        let now: i64 = now.parse().unwrap();
        let got = kernel.decide(&action, parse(authority), &evaluators, now, &[1u8; 16], "r");
        rows += 1;
        if verdict == "-" {
            // the model signs nothing: a refusal or an error, never a decision
            assert!(!matches!(got, Ok(Decided::Minted(_))), "{line}");
            continue;
        }
        let Ok(Decided::Minted(m)) = got else {
            panic!("{line}: {got:?}")
        };
        minted += 1;
        assert_eq!(
            (m.verdict.as_str(), m.expires_at_ms.to_string().as_str()),
            (verdict, exp)
        );
        // what was signed is what the model's body says, and nothing else
        let d = parse_strict(&m.decision).unwrap();
        assert_eq!(string(member(&d, "verdict")), verdict);
        assert_eq!(string(member(&d, "action_binding")), action.binding());
        assert_eq!(string(member(&d, "token_id")), m.token_id);
        // `StackClosed.wireOf`: the minter never signs a transformed payload, the one member
        // that would make the executor run something other than the bound action
        // (`StackClosed.transformed_escapes`)
        assert!(member(&d, "transformed_payload").is_none());
        assert!(member(&d, "containment").is_none());
    }
    // ALLOW everywhere, extra lists of length 0, 1 and 2, three times inside the window
    assert_eq!((rows, minted), (5425, 9));
}
