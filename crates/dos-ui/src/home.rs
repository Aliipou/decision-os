//! The gateway home (`~/.decision-os`): policy, audit log, audit key, locks.
//! The layout is the Python gateway's, so both can share one home:
//! `policy.toml`, `audit.jsonl`, `locks/audit.lock`, plus `keys/audit.key` (new).
//! Shared by `dos-cli` (the proxies and commands) and the dashboard.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use dos_core::sign::{hex_decode_array, hex_encode};

pub struct Home(pub PathBuf);

impl Home {
    pub fn policy(&self) -> PathBuf {
        self.0.join("policy.toml")
    }
    pub fn audit(&self) -> PathBuf {
        self.0.join("audit.jsonl")
    }
    /// The signed chain head `FileSink` keeps next to the log.
    pub fn audit_anchor(&self) -> PathBuf {
        self.0.join("audit.jsonl.anchor")
    }
    pub fn approvals(&self) -> PathBuf {
        self.0.join("approvals")
    }
    pub fn learned(&self) -> PathBuf {
        self.0.join("learned.json")
    }
    pub fn lock(&self) -> PathBuf {
        self.0.join("locks").join("audit.lock")
    }
    pub fn key(&self) -> PathBuf {
        self.0.join("keys").join("audit.key")
    }
}

/// `$HOME/.decision-os`, or `%USERPROFILE%\.decision-os`.
pub fn default_home() -> Option<PathBuf> {
    let base = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))?;
    Some(PathBuf::from(base).join(".decision-os"))
}

/// True when `mode` lets group or others write (the bits that would let another user change
/// the policy or the keys).
pub const fn mode_is_shared(mode: u32) -> bool {
    mode & 0o022 != 0
}

/// Creates `path` and its parents, owner-only (0700) on Unix.
pub fn create_private_dir_all(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Creates the gateway home owner-only and, on Unix, refuses (`Err`) when the home or the
/// policy file is writable by group or others: another user could rewrite the rules or swap
/// the key. On Windows the home sits under the user profile, whose ACL is already private to
/// the user; see docs/SELF-PROTECTION.md.
pub fn prepare(home: &Home) -> Result<(), String> {
    create_private_dir_all(&home.0)
        .map_err(|e| format!("cannot create {}: {e}", home.0.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for p in [home.0.clone(), home.policy()] {
            match std::fs::metadata(&p) {
                Ok(m) if mode_is_shared(m.permissions().mode()) => {
                    return Err(format!(
                        "{} is writable by group or others (mode {:o}); run chmod go-w on it. Refusing to start",
                        p.display(),
                        m.permissions().mode() & 0o777
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && p != home.0 => {}
                Err(e) => return Err(format!("cannot inspect {}: {e}", p.display())),
            }
        }
    }
    Ok(())
}

/// A new random 32-byte key as hex.
pub fn new_secret_hex() -> Result<String, String> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|e| format!("no randomness: {e}"))?;
    Ok(hex_encode(&secret))
}

/// Creates `path` with `contents` only if it does not exist (never overwrites), atomically:
/// the file is written under a temporary name and hard-linked into place, so a concurrent
/// reader never sees a half-written key. `Ok(false)` if it already existed.
pub fn create_new_file(path: &Path, contents: &str) -> std::io::Result<bool> {
    if let Some(dir) = path.parent() {
        create_private_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(contents.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    drop(f);
    let linked = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(true),
        Err(e) if path.exists() && e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn read_key(path: &Path) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read key file {}: {e}", path.display()))?;
    hex_decode_array::<32>(text.trim())
        .map_err(|e| format!("key file {} is not 32 bytes of hex: {e}", path.display()))
}

/// The audit key of a home, created on first use.
pub fn ensure_key(home: &Home) -> Result<[u8; 32], String> {
    let path = home.key();
    if !path.exists() {
        let hex = new_secret_hex()?;
        create_new_file(&path, &hex)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    }
    read_key(&path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn group_or_other_write_is_shared() {
        for (mode, shared) in [
            (0o700, false),
            (0o755, false),
            (0o644, false),
            (0o775, true),
            (0o770, true),
            (0o757, true),
            (0o777, true),
            (0o722, true),
        ] {
            assert_eq!(mode_is_shared(mode), shared, "{mode:o}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_new_home_is_owner_only_and_a_shared_one_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = std::env::temp_dir().join(format!("dos-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = Home(root.join("h"));
        prepare(&home).unwrap_or_else(|e| panic!("{e}"));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home.0), 0o700);
        assert_eq!(ensure_key(&home).map(|_| ()), Ok(()));
        assert_eq!(mode(&home.0.join("keys")), 0o700);
        std::fs::set_permissions(&home.0, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(prepare(&home).unwrap_err().contains("writable by group"));
        std::fs::set_permissions(&home.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(home.policy(), "").unwrap();
        std::fs::set_permissions(home.policy(), std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(prepare(&home).unwrap_err().contains("policy.toml"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
