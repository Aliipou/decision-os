//! The control plane (CEE N2, `design/cee/design.md` 3): the gateway home with its policy,
//! keys, spent store, audit log, approvals and anchors. No permitted filesystem effect may
//! reach it.
//!
//! Directories are compared by file identity (volume serial number and file index on
//! Windows, device and inode on unix) read from an open handle, never by path text: two
//! spellings of one directory (`..`, links, junctions, case, `\\?\` forms) have one
//! identity. UNC, device-namespace and other non-local paths are refused outright.
//!
//! Checked when a broker is opened ([`crate::Broker::open_guarded`]) and again at every
//! effect, against the identity of the very `Dir` handle the effect uses. A grant root
//! overlaps the control plane when the root or one of its ancestors is a control-plane
//! directory, or when a control-plane directory or one of its ancestors is the root.

use std::path::{Path, PathBuf};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, Metadata};

use crate::BrokerError;
use crate::pure;

/// The directories no brokered effect may touch, as configured (resolved at each check).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlPlane {
    paths: Vec<PathBuf>,
}

impl ControlPlane {
    /// The gateway home: everything beneath it is control plane.
    pub fn home(home: &Path) -> ControlPlane {
        ControlPlane::new(vec![home.to_path_buf()])
    }

    /// Control-plane directories. Each must be a local directory that exists.
    pub fn new(paths: Vec<PathBuf>) -> ControlPlane {
        ControlPlane { paths }
    }

    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Every directory resolved now, with its ancestors. A path that cannot be resolved,
    /// is not local, or no path at all, is an uncertain control plane: refused.
    fn resolve(&self) -> Result<Vec<Chain>, BrokerError> {
        if self.paths.is_empty() {
            return Err(refuse("no control-plane path declared"));
        }
        self.paths
            .iter()
            .map(|p| Chain::of(p, "control_plane"))
            .collect()
    }
}

fn refuse(detail: impl Into<String>) -> BrokerError {
    BrokerError::new("control_plane", detail)
}

/// File identity of an open directory handle (the pure core's type).
pub(crate) use crate::pure::FileId as Id;

#[cfg(windows)]
fn id_of_meta(m: &Metadata) -> Option<Id> {
    // Filled from GetFileInformationByHandle for metadata read from an open handle.
    use cap_primitives::fs::_WindowsByHandle;
    Some(Id {
        vol: u64::from(m.volume_serial_number()?),
        idx: m.file_index()?,
    })
}

#[cfg(unix)]
fn id_of_meta(m: &Metadata) -> Option<Id> {
    use cap_std::fs::MetadataExt;
    Some(Id {
        vol: m.dev(),
        idx: m.ino(),
    })
}

#[cfg(not(any(unix, windows)))]
fn id_of_meta(_m: &Metadata) -> Option<Id> {
    None
}

/// Identity of an open directory handle. An unknown identity refuses.
pub(crate) fn id_of_dir(d: &Dir) -> Result<Id, BrokerError> {
    let m = d
        .dir_metadata()
        .map_err(|e| refuse(format!("cannot read directory identity: {:?}", e.kind())))?;
    id_of_meta(&m).ok_or_else(|| refuse("directory identity unknown on this platform"))
}

fn id_of_path(p: &Path, code: &'static str) -> Result<Id, BrokerError> {
    let d = Dir::open_ambient_dir(p, ambient_authority())
        .map_err(|e| BrokerError::new(code, format!("cannot open directory: {:?}", e.kind())))?;
    id_of_dir(&d)
}

/// Refuses UNC (`\\server\share`, `\\?\UNC\...`, also `\\localhost\C$`) and device-namespace
/// paths: only local drive paths are accepted.
#[cfg(windows)]
fn local(p: &Path) -> Result<(), BrokerError> {
    use std::path::{Component, Prefix};
    if let Some(Component::Prefix(pre)) = p.components().next() {
        match pre.kind() {
            Prefix::Disk(_) | Prefix::VerbatimDisk(_) => {}
            _ => {
                return Err(refuse("non-local path (UNC or device namespace) refused"));
            }
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn local(_p: &Path) -> Result<(), BrokerError> {
    Ok(())
}

/// A directory and every ancestor, as identities (the directory itself first).
struct Chain(Vec<Id>);

impl Chain {
    fn of(p: &Path, code: &'static str) -> Result<Chain, BrokerError> {
        local(p)?;
        let c = std::fs::canonicalize(p)
            .map_err(|e| BrokerError::new(code, format!("cannot resolve: {:?}", e.kind())))?;
        local(&c)?;
        c.ancestors()
            .map(|a| id_of_path(a, code))
            .collect::<Result<Vec<_>, _>>()
            .map(Chain)
    }

    /// The directory itself is `h`.
    fn is(&self, h: Id) -> bool {
        self.0.first().is_some_and(|&x| pure::same(x, h))
    }
}

/// The guard an fs broker opened with [`crate::Broker::open_guarded`] carries.
pub(crate) struct Guard {
    cp: ControlPlane,
    root: PathBuf,
    handle: Id,
}

impl Guard {
    /// Load-time check of the root the connector already opened (`handle`).
    pub(crate) fn new(cp: &ControlPlane, root: &Path, handle: Id) -> Result<Guard, BrokerError> {
        let g = Guard {
            cp: cp.clone(),
            root: root.to_path_buf(),
            handle,
        };
        g.check(handle)?;
        Ok(g)
    }

    /// `handle` is the identity of the `Dir` the effect runs through. It must be the handle
    /// checked at load, the configured root must still name it, and neither it nor its
    /// ancestors may meet a freshly resolved control plane (nor contain one).
    pub(crate) fn check(&self, handle: Id) -> Result<(), BrokerError> {
        if !pure::same(handle, self.handle) {
            return Err(refuse("the effect handle is not the checked grant root"));
        }
        let planes = self.cp.resolve()?;
        let root = Chain::of(&self.root, "grant")?;
        if !root.is(handle) {
            return Err(refuse(
                "the grant root path no longer names the opened root",
            ));
        }
        // The decision is the pure core's (Verus and Kani: formal/broker-core).
        if planes
            .iter()
            .any(|p| matches!(pure::guard(&root.0, &p.0), pure::Verdict::Refuse))
        {
            return Err(refuse(
                "the grant root equals, contains or lies inside the control plane",
            ));
        }
        Ok(())
    }
}
