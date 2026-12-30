//! rv60-2: a user upgrading from the Python gateway keeps entries that run
//! `python -m decision_os_min.gateway` (policy verdict alone, no PEP). `install` collects them
//! in `Report::legacy` but the binary never prints it: the server is listed as `already` wrapped.

use std::process::Command;

#[test]
fn install_says_that_a_python_wrapped_server_is_not_on_the_trusted_path() {
    let root = std::env::temp_dir().join(format!("dos-rv60-up-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let user = root.join("user");
    std::fs::create_dir_all(user.join(".cursor")).unwrap();
    let cfg = user.join(".cursor").join("mcp.json");
    let before = r#"{"mcpServers":{"a":{"command":"/usr/bin/python3","args":["-P","-m","decision_os_min.gateway","--home","/h","mcp-proxy","--client","cursor","--server","a","--","npx","a"]}}}"#;
    std::fs::write(&cfg, before).unwrap();
    for action in ["install", "status"] {
        let o = Command::new(env!("CARGO_BIN_EXE_decision-os"))
            .args([action, "--client", "cursor", "--home"])
            .arg(root.join("gate"))
            .env("HOME", &user)
            .env("USERPROFILE", &user)
            .env("APPDATA", &user)
            .env("LOCALAPPDATA", &user)
            .env("XDG_CONFIG_HOME", &user)
            .output()
            .unwrap();
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        let rewrapped = !std::fs::read_to_string(&cfg)
            .unwrap()
            .contains("decision_os_min");
        let low = said.to_lowercase();
        assert!(
            rewrapped || low.contains("python") || low.contains("legacy"),
            "`{action}` left the Python gateway in place and said nothing about it:\n{said}"
        );
    }
}
