//! A real child process tries to write a protected file and fails; the same child
//! writes an allowed directory; without the boundary the same write succeeds (so the
//! refusal is the boundary's doing). Design: `design/os-boundary.md`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_osboundary::{Boundary, spawn_plain};
use std::io::{Read, Write};
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    // The user temp dir: setting a mandatory label needs WRITE_OWNER, which a
    // Modify-only ACL (e.g. a bare D:\ folder) does not grant; the user profile does.
    let d = std::env::temp_dir().join(format!("dos-osb-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn overlapping_protected_and_writable_is_refused() {
    let d = tmp("overlap");
    let b = Boundary {
        protected: vec![d.join("home")],
        writable: vec![d.clone()],
        run_as: None,
    };
    assert!(b.check().is_err());
    assert!(b.spawn("x", &[]).is_err());
    let b = Boundary {
        protected: vec![d.clone()],
        writable: vec![d.join("work")],
        run_as: None,
    };
    assert!(b.prepare().is_err());
}

#[cfg(windows)]
mod windows {
    use super::*;

    fn cmd(b: Option<&Boundary>, script: &str) -> i32 {
        let args = vec!["/d".to_owned(), "/c".to_owned(), script.to_owned()];
        let mut c = match b {
            Some(b) => b.spawn("cmd.exe", &args).unwrap(),
            None => spawn_plain("cmd.exe", &args).unwrap(),
        };
        drop(c.stdin.take());
        let mut out = String::new();
        c.stdout.take().unwrap().read_to_string(&mut out).unwrap();
        c.wait().unwrap()
    }

    fn setup(name: &str) -> (Boundary, PathBuf, PathBuf) {
        let d = tmp(name);
        let home = d.join("home");
        let work = d.join("work");
        std::fs::create_dir_all(&home).unwrap();
        let policy = home.join("policy.toml");
        std::fs::write(&policy, "original").unwrap();
        let b = Boundary {
            protected: vec![home],
            writable: vec![work.clone()],
            run_as: None,
        };
        b.prepare().unwrap();
        (b, policy, work)
    }

    #[test]
    fn child_cannot_write_protected_file_but_can_write_allowed_dir() {
        let (b, policy, work) = setup("deny");
        let code = cmd(Some(&b), &format!("echo pwned>{}", policy.display()));
        assert_ne!(code, 0, "the restricted child wrote the protected file");
        assert_eq!(std::fs::read_to_string(&policy).unwrap(), "original");
        // nor can it create a new file under the protected root
        let new = policy.with_file_name("keys.new");
        let _ = cmd(Some(&b), &format!("echo x>{}", new.display()));
        assert!(
            !new.exists(),
            "the restricted child created a protected file"
        );
        // control: the allowed directory is writable
        let ok = work.join("ok.txt");
        assert_eq!(cmd(Some(&b), &format!("echo fine>{}", ok.display())), 0);
        assert!(std::fs::read_to_string(&ok).unwrap().starts_with("fine"));
    }

    #[test]
    fn without_the_boundary_the_same_write_succeeds() {
        let (_b, policy, _) = setup("plain");
        assert_eq!(cmd(None, &format!("echo pwned>{}", policy.display())), 0);
        assert!(
            std::fs::read_to_string(&policy)
                .unwrap()
                .starts_with("pwned")
        );
    }

    #[test]
    fn restricted_child_stdio_round_trips() {
        let (b, _, _) = setup("stdio");
        let mut c = b.spawn("sort.exe", &[]).unwrap();
        let mut i = c.stdin.take().unwrap();
        i.write_all(b"b\r\na\r\n").unwrap();
        drop(i);
        let mut out = String::new();
        c.stdout.take().unwrap().read_to_string(&mut out).unwrap();
        assert_eq!(c.wait().unwrap(), 0);
        assert_eq!(out.split_whitespace().collect::<Vec<_>>(), ["a", "b"]);
    }

    #[test]
    fn kill_stops_a_restricted_child() {
        let (b, _, _) = setup("kill");
        let mut c = b.spawn("cmd.exe", &["/d".into(), "/k".into()]).unwrap();
        assert_eq!(c.try_wait().unwrap(), None);
        c.kill().unwrap();
        assert!(c.wait().unwrap() != 0);
    }
}
