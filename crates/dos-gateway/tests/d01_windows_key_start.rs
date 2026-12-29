//! D-01 made the trusted path the default, so every `mcp-proxy` start opens the kernel key.
//! On Windows the key's owner-only ACL is set and checked through PowerShell, about a second
//! per process on a CI runner and several on a loaded one. PR #60 run 52584212391 (attempt
//! 1, Windows job 162708745454): four e2e ask tests waited ~7-14 s for the first approval
//! and never saw it; attempt 2 on the same merge commit passed. A first start ran three
//! PowerShell processes (set the ACL, read it back, check it again).
//!
//! A first start creates and checks the key in at most two PowerShell processes and a later
//! start in one, and the key is still owner-only. Off Windows nothing runs PowerShell and
//! this file has no test (not run there, which is not a pass).
#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use dos_gateway::trusted::{check_owner_only, ensure_kernel_key, powershell_runs};

#[test]
fn a_first_start_runs_at_most_two_powershell_processes_and_a_later_start_one() {
    let dir = std::env::temp_dir().join(format!("dos-d01-pscount-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let before = powershell_runs();
    let seed = ensure_kernel_key(&dir).unwrap();
    let first = powershell_runs().saturating_sub(before);
    assert!(
        first <= 2,
        "creating the kernel key ran {first} PowerShell processes (at most 2)"
    );

    let before = powershell_runs();
    assert_eq!(ensure_kernel_key(&dir).unwrap(), seed);
    let later = powershell_runs().saturating_sub(before);
    assert_eq!(
        later, 1,
        "opening an existing kernel key ran {later} PowerShell processes"
    );

    // Fewer processes, same guarantee: the key is owner-only.
    assert_eq!(check_owner_only(&dir.join("kernel.key")), Ok(()));
}
