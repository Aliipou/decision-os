//! Filesystem connector. One `cap_std::fs::Dir` is opened on the granted root when the broker
//! starts; every operation resolves beneath it at the moment of the operation, so `..`,
//! absolute paths, symlinks and junctions cannot leave the root (no check-then-use race).

use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};

use crate::{BrokerError, Output};

pub(crate) struct FsConnector {
    root: Dir,
    max_bytes: u64,
}

fn io(op: &str, e: &std::io::Error) -> BrokerError {
    // The kind only: no absolute paths or OS text that could name things outside the root.
    BrokerError::new("io", format!("{op}: {:?}", e.kind()))
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

impl FsConnector {
    pub(crate) fn open(root: &Path, max_bytes: u64) -> Result<FsConnector, BrokerError> {
        let dir = Dir::open_ambient_dir(root, ambient_authority())
            .map_err(|e| BrokerError::new("grant", format!("cannot open root: {:?}", e.kind())))?;
        Ok(FsConnector {
            root: dir,
            max_bytes,
        })
    }

    pub(crate) fn read(&self, rel: &Path) -> Result<Output, BrokerError> {
        let mut f = self.root.open(rel).map_err(|e| io("open", &e))?;
        let meta = f.metadata().map_err(|e| io("metadata", &e))?;
        if !meta.is_file() {
            return Err(BrokerError::new("io", "not a regular file"));
        }
        if meta.len() > self.max_bytes {
            return Err(BrokerError::new("too_large", "file larger than max_bytes"));
        }
        // Bounded even if the file grows between metadata and read.
        let mut buf = Vec::new();
        Read::by_ref(&mut f)
            .take(self.max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| io("read", &e))?;
        if buf.len() as u64 > self.max_bytes {
            return Err(BrokerError::new("too_large", "file larger than max_bytes"));
        }
        Ok(Output::Read(buf))
    }

    pub(crate) fn list(&self, rel: &Path) -> Result<Output, BrokerError> {
        let entries = self.root.read_dir(rel).map_err(|e| io("read_dir", &e))?;
        let mut names = Vec::new();
        for e in entries {
            let e = e.map_err(|e| io("read_dir", &e))?;
            let name = e.file_name();
            let Some(s) = name.to_str() else {
                return Err(BrokerError::new(
                    "io",
                    "a name in the directory is not UTF-8",
                ));
            };
            names.push(s.to_owned());
        }
        names.sort();
        Ok(Output::Listing(names))
    }

    /// Atomic replace: a temp file in the same directory, flushed, then renamed over the
    /// name. A reader never sees a partial file; a name that is a link is replaced, its
    /// target is never opened.
    pub(crate) fn write(&self, rel: &Path, content: &[u8]) -> Result<Output, BrokerError> {
        if content.len() as u64 > self.max_bytes {
            return Err(BrokerError::new(
                "too_large",
                "content larger than max_bytes",
            ));
        }
        let (parent, name) = split(rel)?;
        let dir = match parent {
            Some(p) => self.root.open_dir(p).map_err(|e| io("open parent", &e))?,
            None => self.root.try_clone().map_err(|e| io("open root", &e))?,
        };
        match dir.symlink_metadata(name) {
            Ok(m) if m.is_dir() => return Err(BrokerError::new("io", "target is a directory")),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io("stat target", &e)),
        }
        let tmp = format!(
            "{TEMP_PREFIX}{}-{}.tmp",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::SeqCst)
        );
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let result = (|| {
            let mut f = dir
                .open_with(&tmp, &opts)
                .map_err(|e| io("create temp", &e))?;
            f.write_all(content).map_err(|e| io("write", &e))?;
            f.sync_all().map_err(|e| io("sync", &e))?;
            drop(f);
            dir.rename(&tmp, &dir, name).map_err(|e| io("rename", &e))
        })();
        if result.is_err() {
            let _ = dir.remove_file(&tmp);
        }
        result?;
        Ok(Output::Written {
            bytes: content.len() as u64,
        })
    }

    /// Removes a file or a link (never a link's target, never a directory).
    pub(crate) fn delete(&self, rel: &Path) -> Result<Output, BrokerError> {
        let m = self
            .root
            .symlink_metadata(rel)
            .map_err(|e| io("stat", &e))?;
        if m.is_dir() {
            return Err(BrokerError::new("io", "is a directory"));
        }
        self.root.remove_file(rel).map_err(|e| io("remove", &e))?;
        Ok(Output::Deleted)
    }
}

/// Prefix of the broker's own temp files (removed on every failure path).
const TEMP_PREFIX: &str = ".dos-broker-";

fn split(rel: &Path) -> Result<(Option<&Path>, &Path), BrokerError> {
    let name = rel
        .file_name()
        .map(Path::new)
        .ok_or_else(|| BrokerError::new("bad_path", "no file name"))?;
    let parent = rel.parent().filter(|p| !p.as_os_str().is_empty());
    Ok((parent, name))
}

/// For callers that need the resource id of a relative path (`/`-separated).
pub(crate) fn display(rel: &Path) -> String {
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    parts.join("/")
}
