//! MEDIATION-01 failure modes: every setup failure refuses, and no tool process runs.
//! Runs unprivileged (the normal test matrix and the os-boundary CI job as the runner user).
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::{BoundaryError, OsBoundary};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "dos-obr-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("work")).unwrap();
    std::fs::create_dir_all(d.join("state")).unwrap();
    Dir(d)
}

fn spawn_marker(b: &OsBoundary, marker: &Path) -> Result<(), BoundaryError> {
    let args = vec!["write".to_owned(), marker.to_string_lossy().into_owned()];
    b.spawn(Path::new(PROBE), &args).map(|c| {
        let _ = c.child.wait_with_output();
    })
}

#[test]
fn unprivileged_gateway_refuses_and_runs_nothing() {
    assert!(
        !nix::unistd::geteuid().is_root(),
        "run this test unprivileged: it checks the refusal when the uid drop and the \
         network namespace are not possible"
    );
    let d = dir("unpriv");
    let marker = d.0.join("work").join("marker");
    let b = OsBoundary::new(d.0.join("work"), 65534, 65534).protect(d.0.join("state"));
    let r = spawn_marker(&b, &marker);
    let e = r.expect_err("an unprivileged gateway must refuse strict mode");
    eprintln!("refused: {e}");
    // The first layer is the network namespace, which needs CAP_SYS_ADMIN.
    assert!(matches!(e, BoundaryError::Netns(_)), "{e}");
    assert!(!marker.exists(), "a tool process ran despite the refusal");
}

#[test]
fn run_as_root_or_own_uid_refuses() {
    let d = dir("root");
    let marker = d.0.join("work").join("marker");
    for uid in [0, nix::unistd::geteuid().as_raw()] {
        let b = OsBoundary::new(d.0.join("work"), uid, 65534);
        let e = spawn_marker(&b, &marker).expect_err("tool uid must differ");
        assert!(matches!(e, BoundaryError::Config(_)), "{e}");
    }
    assert!(!marker.exists());
}

#[test]
fn protected_path_overlapping_an_allowed_root_refuses() {
    let d = dir("overlap");
    let marker = d.0.join("work").join("marker");
    // Workdir inside the protected dir.
    let b = OsBoundary::new(d.0.join("work"), 65534, 65534).protect(&d.0);
    assert!(matches!(
        spawn_marker(&b, &marker),
        Err(BoundaryError::Config(_))
    ));
    // Protected dir inside the workdir.
    let b = OsBoundary::new(&d.0, 65534, 65534).protect(d.0.join("state"));
    assert!(matches!(
        spawn_marker(&b, &marker),
        Err(BoundaryError::Config(_))
    ));
    // Protected dir inside a read root.
    let b = OsBoundary::new(d.0.join("work"), 65534, 65534)
        .allow_read(&d.0)
        .protect(d.0.join("state"));
    assert!(matches!(
        spawn_marker(&b, &marker),
        Err(BoundaryError::Config(_))
    ));
    assert!(!marker.exists());
}

#[test]
fn missing_paths_and_relative_programs_refuse() {
    let d = dir("missing");
    let marker = d.0.join("work").join("marker");
    let b = OsBoundary::new(d.0.join("nope"), 65534, 65534);
    assert!(matches!(
        spawn_marker(&b, &marker),
        Err(BoundaryError::Config(_))
    ));
    let b = OsBoundary::new(d.0.join("work"), 65534, 65534).allow_exec(d.0.join("no-such-bin"));
    assert!(matches!(
        spawn_marker(&b, &marker),
        Err(BoundaryError::Config(_))
    ));
    let b = OsBoundary::new(d.0.join("work"), 65534, 65534);
    let r = b.spawn(Path::new("dos-exec-probe"), &[]);
    assert!(matches!(r, Err(BoundaryError::Config(_))));
    assert!(!marker.exists());
}

#[test]
fn proxy_with_a_refused_boundary_never_starts_the_server() {
    use dos_exec::{CallRequest, DecisionEngine, EngineError, Proxy, StaticVerdict, Verdict};
    use std::sync::Arc;
    struct AllowAll;
    impl DecisionEngine for AllowAll {
        fn decide(&self, _: &CallRequest, _: Option<&str>) -> Result<Verdict, EngineError> {
            Ok(Verdict::Allow {
                reason: "test".into(),
            })
        }
        fn static_decision(
            &self,
            _: &str,
            _: &str,
            _: &[String],
        ) -> Result<StaticVerdict, EngineError> {
            Ok(StaticVerdict::Allow)
        }
        fn hide_denied_tools(&self) -> bool {
            false
        }
    }
    let d = dir("proxy");
    let marker = d.0.join("work").join("marker");
    // uid 0 is a config refusal on every machine, privileged or not.
    let b = OsBoundary::new(d.0.join("work"), 0, 0);
    let proxy = Proxy::new(Arc::new(AllowAll), "probe").with_os_boundary(b);
    let argv = vec![
        PROBE.to_owned(),
        "write".to_owned(),
        marker.to_string_lossy().into_owned(),
    ];
    let code = proxy.run(&argv, std::io::empty(), std::io::sink());
    assert_eq!(code, 126);
    assert!(!marker.exists(), "the server ran despite the refusal");
}
