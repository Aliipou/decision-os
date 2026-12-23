//! The control plane (CEE N2, `design/cee/design.md` 3): the gateway home with its policy,
//! keys, spent store, audit log, approvals and anchors. No permitted filesystem effect may
//! reach it.
//!
//! Checked twice: when a broker is opened ([`crate::Broker::open_guarded`]: a grant root
//! that equals, contains or lies inside a control-plane path is refused), and at every
//! effect (the grant root, the control plane and the target are resolved again; if they
//! meet, or the control plane can no longer be resolved, the effect is refused). cap-std
//! keeps every operation beneath the root; this guard keeps the root away from the control
//! plane.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::BrokerError;

/// The paths no brokered effect may touch, as configured (resolved at each check).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlPlane {
    paths: Vec<PathBuf>,
}

impl ControlPlane {
    /// The gateway home: everything beneath it is control plane.
    pub fn home(home: &Path) -> ControlPlane {
        ControlPlane::new(vec![home.to_path_buf()])
    }

    pub fn new(paths: Vec<PathBuf>) -> ControlPlane {
        ControlPlane { paths }
    }

    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Every path resolved now. A path that cannot be resolved, or no path at all, is an
    /// uncertain control plane: refused.
    fn resolve(&self) -> Result<Vec<PathBuf>, BrokerError> {
        if self.paths.is_empty() {
            return Err(refuse("no control-plane path declared"));
        }
        self.paths
            .iter()
            .map(|p| {
                std::fs::canonicalize(p).map_err(|e| {
                    refuse(format!(
                        "cannot resolve a control-plane path: {:?}",
                        e.kind()
                    ))
                })
            })
            .collect()
    }
}

fn refuse(detail: impl Into<String>) -> BrokerError {
    BrokerError::new("control_plane", detail)
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn root_clear(planes: &[PathBuf], root: &Path) -> Result<(), BrokerError> {
    if planes.iter().any(|p| overlaps(root, p)) {
        return Err(refuse(
            "the grant root equals, contains or lies inside the control plane",
        ));
    }
    Ok(())
}

/// The guard an fs broker opened with [`crate::Broker::open_guarded`] carries.
pub(crate) struct Guard {
    cp: ControlPlane,
    root: PathBuf,
}

impl Guard {
    /// Load-time check. The root must resolve (`grant`) and must not meet the control plane.
    pub(crate) fn new(cp: &ControlPlane, root: &Path) -> Result<Guard, BrokerError> {
        let planes = cp.resolve()?;
        let r = std::fs::canonicalize(root).map_err(|e| {
            BrokerError::new("grant", format!("cannot resolve root: {:?}", e.kind()))
        })?;
        root_clear(&planes, &r)?;
        Ok(Guard {
            cp: cp.clone(),
            root: root.to_path_buf(),
        })
    }

    /// Effect-time check on freshly resolved paths: the root again, then the target
    /// (relative to the root) if there is one.
    pub(crate) fn check(&self, rel: Option<&Path>) -> Result<(), BrokerError> {
        let planes = self.cp.resolve()?;
        let r = std::fs::canonicalize(&self.root)
            .map_err(|e| refuse(format!("cannot resolve the grant root: {:?}", e.kind())))?;
        root_clear(&planes, &r)?;
        if let Some(rel) = rel {
            let target = resolve_existing_prefix(&r.join(rel));
            if planes.iter().any(|p| target.starts_with(p)) {
                return Err(refuse("the target resolves into the control plane"));
            }
        }
        Ok(())
    }
}

/// Resolves the longest existing ancestor of `t` (links followed) and appends the rest.
fn resolve_existing_prefix(t: &Path) -> PathBuf {
    let mut rest: Vec<OsString> = Vec::new();
    let mut cur = t;
    loop {
        if let Ok(mut out) = std::fs::canonicalize(cur) {
            for n in rest.iter().rev() {
                out.push(n);
            }
            return out;
        }
        match (cur.parent(), cur.file_name()) {
            (Some(p), Some(n)) => {
                rest.push(n.to_os_string());
                cur = p;
            }
            _ => return t.to_path_buf(),
        }
    }
}
