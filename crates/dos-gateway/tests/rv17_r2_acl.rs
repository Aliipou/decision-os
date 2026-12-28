//! Round-2 verifier probes for the kernel key ACL check (PR #17).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_gateway::trusted::owner_only_sddl;

/// SDDL prints well-known SIDs as aliases. The author handled `LA` (built-in Administrator)
/// only. A gateway that runs as LocalSystem / LocalService / NetworkService (a service, mode
/// B) gets its own SID written back as `SY` / `LS` / `NS`, so the exact-DACL check refuses
/// the key it just created and the gateway never starts.
#[test]
fn rv17_r2_01_well_known_service_account_aliases_are_the_owner() {
    for (sid, alias) in [("S-1-5-18", "SY"), ("S-1-5-19", "LS"), ("S-1-5-20", "NS")] {
        let sddl = format!("D:PAI(A;;FA;;;{alias})");
        assert!(
            owner_only_sddl(&sddl, sid),
            "{sddl} is owner-only for {sid} but was refused"
        );
    }
}

/// `ensure_kernel_key` re-checks the ACL at every load through `icacls /save <key>.sddl`, a
/// fixed temporary name next to the key. Two gateways of one home starting together (an MCP
/// server and the model proxy) delete and overwrite each other's file, so a load that should
/// succeed fails ("cannot read the saved ACL").
#[cfg(windows)]
#[test]
fn rv17_r2_02_concurrent_loads_of_an_owner_only_key_all_succeed() {
    use dos_gateway::trusted::ensure_kernel_key;
    let dir = std::env::temp_dir().join(format!("rv17-r2-02-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let seed = ensure_kernel_key(&dir).unwrap();
    let results: Vec<Result<[u8; 32], String>> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    let mut last = Ok(seed);
                    for _ in 0..4 {
                        last = ensure_kernel_key(&dir);
                        if last.is_err() {
                            break;
                        }
                    }
                    last
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let _ = std::fs::remove_dir_all(&dir);
    let errs: Vec<&String> = results.iter().filter_map(|r| r.as_ref().err()).collect();
    assert!(errs.is_empty(), "concurrent loads failed: {errs:?}");
}
