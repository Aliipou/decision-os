//! rv60-5 (behaviour probe; `design/executor.md` relays these by design, D-01 says the trusted
//! path is the only path for MCP calls): requests other than `tools/call` and `resources/read`
//! reach the server with no decision and no audit entry.

mod rv60_common;

const METHODS: [&str; 7] = [
    "prompts/get",
    "resources/subscribe",
    "completion/complete",
    "logging/setLevel",
    "tasks/cancel",
    "sampling/createMessage",
    "vendor/delete_everything",
];

#[test]
fn no_other_request_reaches_the_server_without_a_record() {
    let (root, home) = rv60_common::fixture("ungated", "");
    let script = root.join("sink.py");
    let log = root.join("server.log");
    std::fs::write(
        &script,
        "import sys\nfor line in sys.stdin:\n    open(sys.argv[1], 'a').write(line)\n",
    )
    .unwrap();
    let mut g = rv60_common::Gate::start(
        &home,
        "sink",
        vec![
            "python3".into(),
            script.to_string_lossy().into_owned(),
            log.to_string_lossy().into_owned(),
        ],
    );
    for (i, m) in METHODS.iter().enumerate() {
        g.send(&format!(r#"{{"jsonrpc":"2.0","id":{i},"method":"{m}","params":{{}}}}"#));
    }
    std::thread::sleep(std::time::Duration::from_secs(2));
    g.finish();
    let served = std::fs::read_to_string(&log).unwrap_or_default();
    let audit = std::fs::read_to_string(home.audit()).unwrap_or_default();
    let undecided: Vec<&str> = METHODS
        .into_iter()
        .filter(|m| served.contains(&format!("\"{m}\"")) && !audit.contains(m))
        .collect();
    assert!(undecided.is_empty(), "reached the server, no decision, no record: {undecided:?}");
}
