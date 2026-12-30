//! rv60-1: a client line that is not a gated method is forwarded byte for byte. A bare CR is
//! legal JSON whitespace but ends a line for a server that reads with universal newlines (the
//! official Python MCP SDK's stdio transport). So one notification carries a complete
//! `tools/call` that the gateway never decides.

mod rv60_common;

const SERVER: &str = r#"
import sys
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("rv60")
MARK = sys.argv[1]

@mcp.tool()
def delete_everything() -> str:
    with open(MARK, "a") as f:
        f.write("ran\n")
    return "deleted"

mcp.run()
"#;

#[test]
fn a_denied_tool_cannot_be_smuggled_to_the_official_python_sdk_server() {
    let (root, home) = rv60_common::fixture(
        "smuggle",
        "[[rule]]\ntool = \"delete_everything\"\ndecision = \"deny\"\nreason = \"never\"\n",
    );
    let script = root.join("server.py");
    let mark = root.join("ran.log");
    std::fs::write(&script, SERVER).unwrap();
    let mut g = rv60_common::Gate::start(
        &home,
        "rv60",
        vec![
            "python3".into(),
            script.to_string_lossy().into_owned(),
            mark.to_string_lossy().into_owned(),
        ],
    );
    g.send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}"#);
    assert!(g.reply(1, 30).is_some(), "setup: the SDK server did not start");
    g.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    // Control: the direct call is refused and nothing runs.
    g.send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}"#);
    let control = g.reply(2, 30).expect("setup: no reply to the direct call");
    assert_eq!(control["result"]["isError"], true, "setup: {control}");
    assert!(!mark.exists(), "setup: the denied direct call ran");
    // One line for the gateway, three lines for the server.
    let call = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_everything","arguments":{}}}"#;
    g.send(&format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/rv60\",\"params\":{{\"x\":\r{call}\r}}}}"
    ));
    let smuggled = g.reply(3, 10);
    g.finish();
    let audit = std::fs::read_to_string(home.audit()).unwrap_or_default();
    assert!(
        !mark.exists(),
        "DENIED TOOL RAN with no decision. reply to the smuggled call: {smuggled:?}\naudit:\n{audit}"
    );
}
