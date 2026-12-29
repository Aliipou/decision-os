//! Guard for RV46-1: every `SpentStore` trait method must be forwarded by the gateway's
//! spent-store wrappers (`BoxedSpent`, `SharedSqlite` in `src/trusted.rs`). The trait gives
//! durability-relevant methods safe-looking defaults (no durable mark, no floor), so a
//! wrapper that forgets one compiles and silently drops the store's guarantee. This test
//! reads the trait and the wrappers from source and fails when a method is not forwarded,
//! including any method added to the trait later.

const STORE_RS: &str = include_str!("../../dos-core/src/store.rs");
const TRUSTED_RS: &str = include_str!("../src/trusted.rs");

/// The text after `header` up to the first line that is exactly `}`.
fn block<'a>(src: &'a str, header: &str) -> Option<&'a str> {
    let (_, rest) = src.split_once(header)?;
    let (body, _) = rest.split_once("\n}")?;
    Some(body)
}

/// Method names declared with `fn name(` in a trait or impl block.
fn methods(body: &str) -> Vec<String> {
    body.lines()
        .filter_map(|l| l.trim_start().strip_prefix("fn "))
        .filter_map(|l| l.split_once('(').map(|(n, _)| n.trim().to_owned()))
        .collect()
}

#[test]
fn wrappers_forward_every_spent_store_method() {
    let trait_body = block(STORE_RS, "pub trait SpentStore {");
    assert!(
        trait_body.is_some(),
        "SpentStore trait not found in dos-core"
    );
    let wanted = methods(trait_body.unwrap_or_default());
    for required in [
        "try_spend",
        "high_water",
        "raise_high_water",
        "time_floor",
        "time_ceiling",
        "try_spend_at",
    ] {
        assert!(
            wanted.iter().any(|m| m == required),
            "parser lost {required}: {wanted:?}"
        );
    }
    for wrapper in ["BoxedSpent", "SharedSqlite"] {
        let header = format!("impl SpentStore for {wrapper} {{");
        let body = block(TRUSTED_RS, &header);
        assert!(body.is_some(), "{wrapper} impl not found in trusted.rs");
        let have = methods(body.unwrap_or_default());
        let missing: Vec<&String> = wanted.iter().filter(|m| !have.contains(m)).collect();
        assert!(
            missing.is_empty(),
            "{wrapper} does not forward {missing:?}: the trait default would apply (RV46-1)"
        );
    }
}
