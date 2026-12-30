//! rv60-4: the tests of the legacy path checked that the signed log says a call ran because a
//! human approved it. PR #60 dropped that check; on the trusted path no entry says so.

mod rv60_common;

#[test]
fn the_signed_log_records_that_a_human_approved_the_call() {
    let (root, home) = rv60_common::fixture(
        "approval",
        "ask_timeout_seconds = 30\n[[rule]]\ntool = \"write_file\"\ndecision = \"ask\"\n",
    );
    let log = root.join("server.log");
    let dir = home.approvals();
    let human = std::thread::spawn(move || {
        for _ in 0..600 {
            if let Some(p) = dos_ui::approvals::pending(&dir).first() {
                dos_ui::approvals::resolve(&dir, &p.id, true);
                return p.id.clone();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("setup: no pending approval");
    });
    let mut g = rv60_common::Gate::start(
        &home,
        "fake",
        vec![rv60_common::fake_server(), log.to_string_lossy().into_owned()],
    );
    g.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/tmp/rv60"}}}"#);
    let r = g.reply(2, 40).expect("setup: no reply");
    let id = human.join().unwrap();
    g.finish();
    assert!(r.get("result").is_some(), "setup: {r}");
    let audit = std::fs::read_to_string(home.audit()).unwrap();
    assert!(
        audit.contains(&id) || audit.contains("approv"),
        "no entry records the human approval {id}:\n{audit}"
    );
}
