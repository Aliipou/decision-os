//! rv60-3: two in-flight calls with one JSON-RPC id. The second forward replaces the first
//! call's reply channel, so a call that ran is answered "the MCP server exited".

mod rv60_common;

#[test]
fn a_duplicate_in_flight_id_does_not_report_a_running_call_as_failed() {
    let (root, home) = rv60_common::fixture("dup", "profile = \"open\"\n");
    let log = root.join("server.log");
    let mut g = rv60_common::Gate::start(
        &home,
        "fake",
        vec![rv60_common::fake_server(), log.to_string_lossy().into_owned()],
    );
    for n in 1..=2 {
        g.send(&format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"slow","arguments":{{"n":{n}}}}}}}"#
        ));
    }
    std::thread::sleep(std::time::Duration::from_secs(3));
    let replies = g.finish();
    let served = std::fs::read_to_string(&log).unwrap_or_default();
    let audit = std::fs::read_to_string(home.audit()).unwrap_or_default();
    assert!(
        !replies.iter().any(|r| r.to_string().contains("server exited")),
        "the server is alive and ran {} calls, but the client was told it exited: {replies:?}\naudit:\n{audit}",
        served.lines().count()
    );
}
