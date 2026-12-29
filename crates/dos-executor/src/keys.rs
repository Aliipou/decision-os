//! The executor's one secret, its audit log signing seed `audit.key`, in its own home (a copy
//! of `dos_keyd::keys`; the executor does not link dos-keyd). Created on first use, never overwritten.
//! On Unix the home is created 0700, each key 0600, and a key readable by group or others
//! is refused. On Windows the file ACL is the deployment's job (`design/keyd-split.md` 6,
//! ESCALATION E-KEYD-2); keyd refuses nothing there yet.

use std::io::Write as _;
use std::path::Path;

use dos_core::sign::{hex_decode_array, hex_encode};

pub fn ensure_seed(home: &Path, name: &str) -> Result<[u8; 32], String> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        b.mode(0o700);
    }
    b.create(home)
        .map_err(|e| format!("cannot create {}: {e}", home.display()))?;
    let path = home.join(name);
    if !path.exists() {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| format!("no randomness: {e}"))?;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            o.mode(0o600);
        }
        let mut f = o
            .open(&path)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        f.write_all(hex_encode(&seed).as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is readable by other users (mode {:o}); refusing to use it",
                path.display(),
                mode & 0o777
            ));
        }
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    hex_decode_array::<32>(text.trim())
        .map_err(|_| format!("{} is not 32 bytes of hex", path.display()))
}
