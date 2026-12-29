//! D-06: the policy engine never reads the process environment. Its path normalisation
//! (`~` expansion, as the oracle's `expanduser`) gets exactly these variables, read once
//! when the engine is built; any other `$VAR` or `%VAR%` in a policy pattern or a call's
//! argument stays literal, so an ambient variable can neither widen nor narrow a decision,
//! and the decision is about the same bytes the tool receives.

/// The only variables `~` expansion may read: `HOME` (POSIX) and the Windows home ones.
pub const POLICY_PATH_VARS: [&str; 5] =
    ["HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "USERNAME"];

/// The allow-listed variables that are set in this process, as `(name, value)`.
pub fn policy_path_vars() -> Vec<(String, String)> {
    POLICY_PATH_VARS
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).to_owned(), v)))
        .collect()
}
