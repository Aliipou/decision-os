//! MEDIATION-01 on Windows and macOS: strict mode refuses; it never runs a tool unconfined.
#![cfg(not(target_os = "linux"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::{BoundaryError, OsBoundary};
use std::path::Path;

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");

#[test]
fn strict_mode_refuses_off_linux() {
    let work = std::env::temp_dir();
    let b = OsBoundary::new(&work, 65534, 65534);
    let r = b.spawn(Path::new(PROBE), &["ids".to_owned()]);
    match r {
        Err(BoundaryError::Unsupported(msg)) => assert!(msg.contains("strict"), "{msg}"),
        Err(e) => panic!("wrong refusal: {e}"),
        Ok(_) => panic!("a tool ran without an OS boundary"),
    }
}

#[test]
fn proxy_with_a_boundary_refuses_off_linux() {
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
    let dir = std::env::temp_dir().join(format!("dos-obu-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("marker");
    let _ = std::fs::remove_file(&marker);
    let b = OsBoundary::new(&dir, 65534, 65534);
    let proxy = Proxy::new(Arc::new(AllowAll), "probe").with_os_boundary(b);
    // The fake MCP server would create its log file (argv[1]) as soon as it logs; the
    // probe would write the marker. Either way the marker proves a run.
    let argv = vec![
        PROBE.to_owned(),
        "write".to_owned(),
        marker.to_string_lossy().into_owned(),
    ];
    assert_eq!(proxy.run(&argv, std::io::empty(), std::io::sink()), 126);
    assert!(!marker.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
