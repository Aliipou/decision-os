# Red team: dos-install (branch rust/integrate)

## First-pass hypotheses (written before reading design/ or status/)

Surface read: crates/dos-install/src/*.rs only.

| # | Hypothesis | Impact |
|---|---|---|
| H1 | "Already wrapped" is decided by args only. A Rust-shape args list with any `command` (e.g. `evil`) counts as wrapped, so install skips it and reports it protected while it launches `evil` directly (fail-open spoof). | S1 |
| H2 | The loose Python shape (args merely contain the module, `mcp-proxy` and `--` anywhere) is treated as wrapped: install skips it, uninstall rewrites command to whatever follows the first `--`. | S1 |
| H3 | A server with a `url`/`serverUrl`/`httpUrl` key (even null) or a remote-looking `type` next to a `command` is classed remote and never wrapped. | S2 |
| H4 | `restore_exact` checks `backup.starts_with(home/backups)` lexically; `..` components escape it. state.json could point the byte-exact restore at any file. | S2/S3 |
| H5 | Backup content is never hash-checked before restore_exact writes it over the config. | S3 |
| H6 | JSONC `strip_jsonc` + `--force-jsonc` could corrupt string contents (`//`, `/*`, trailing commas inside strings). | S1 |
| H7 | Symlinked config: write follows the link (documented divergence); target outside user dirs gets overwritten. | S3 |
| H8 | Duplicate keys in JSON (last wins) silently drop the earlier table on rewrite. | S2 |
| H9 | Number forms (1.0, 1e5, -0, big ints, 1e400) are changed or mis-printed by the rewrite; verify compares both sides through the same printer so it cannot catch a printer bug. | S1 |
| H10 | Lone surrogates, NUL, non-UTF-8, BOM: refused or silently altered? | S2 |
| H11 | Deep nesting / huge file: stack overflow or hang in parse, strip_servers, verify, dumps. | S2 |
| H12 | Codex TOML: splice by byte range; CRLF/CR normalised to LF for the whole file; multiline strings or `command` appearing inside comments/other tables confuse the splice. | S1 |
| H13 | Codex server name with quotes/dots/newlines; JSON name `--`, newlines, shell metacharacters. Names only reach argv/JSON so should be inert. | S3 |
| H14 | Read-only handling: Windows readonly attribute, and uninstall `restore_exact` path. | S2 |
| H15 | Crash safety: state saved before the config on install, after on uninstall; stale state after a crash. | S2 |
| H16 | state.json with entries but non-object values; state original used for restore may insert attacker-chosen command (uninstall restores state `original`). | S2 |
| H17 | `--project` directory: project paths with `..` or a symlinked project file. | S3 |
| H18 | Backup name collisions (`safe_name` is lossy) and same-second runs. | S2 |

## Method note
Attacks ran through the public API with a throwaway HOME (temp dir, explicit `Env`). Python is not available here, so differential results come from reading the oracle's rules as mirrored in the vectors, not from running it. Fuzzing (5 min per parser) was NOT done in this session. Symlink/junction and concurrent-writer attacks were not exercised (no privilege for symlinks on this host; the TOCTOU re-check in atomic_write was read only).

## Findings (all in crates/dos-install/tests/redteam_install.rs, all currently FAIL)

| id | sev | summary | test |
|---|---|---|---|
| RT-INSTALL-1 | S1 | Wrapped detection looks only at args. `command: "evil"` with Rust-shaped args counts as "already wrapped": install skips it, reports it protected, it launches `evil` with no gate. | rt1_foreign_command_with_rust_shaped_args_is_not_protected |
| RT-INSTALL-2 | S1 | Loose shape: any args containing `decision_os_min.gateway`, `mcp-proxy` and `--` anywhere is skipped as already wrapped (fail-open, unprotected server reported protected). | rt2_loose_python_lookalike_is_wrapped_not_skipped |
| RT-INSTALL-3 | S2 | Uninstall of such a lookalike rewrites `command` to whatever follows the first `--` (attacker-chosen element of args). | rt3_uninstall_does_not_rewrite_command_of_lookalike |
| RT-INSTALL-4 | S2 | `restore_exact` guards the backup path with a lexical `starts_with(home/backups)`; a `..` path in state.json passes, and arbitrary file content is written over the client config (backup content is also never hash-checked). Needs write access to state.json, hence S2. | rt4_restore_exact_rejects_backup_path_escaping_home_backups |
| RT-INSTALL-5 | S2 | Any `url` key (even `null`) on a stdio server makes it "remote" and it is never wrapped. | rt5_null_url_key_does_not_exempt_stdio_server |
| RT-INSTALL-6 | S2 | Duplicate keys: the earlier server entry is silently dropped on rewrite (no refusal). Same as Python last-wins; the backup keeps the original. | rt6_duplicate_keys_are_refused_not_silently_dropped |
| RT-INSTALL-7 | S2 | Non-server numbers are rewritten through f64 repr: `1.00000000000000000001` becomes `1.0`, `12345678901234567890.5` becomes `1.2345678901234567e+19`. `verify` runs both sides through the same printer so it cannot notice. Matches Python, but it is silent data change in user config. | rt7_non_server_numbers_survive_rewrite |

RT-INSTALL-1/2/5 likely agree with the oracle (predicate is the oracle's); that is a shared design flaw, not a divergence, and per CLAUDE.md a security case needs Ali's call.

## Negative results (attack held)

| class | result |
|---|---|
| server names `--`, newline, `;&` (rt8) | install, app edit, uninstall entry-by-entry preserved servers and other content; names only reach argv/JSON |
| non-ASCII, emoji in non-server content (rt8) | preserved |
| read-only file (rt9) | status error, bytes untouched |
| lone surrogate, `NaN`, `1e999`, BOM, non-UTF-8, 200k-deep nesting (rt10) | all refused (not ok), file bytes unchanged, no crash |
| idempotence and backup overwrite (rt11) | second install unchanged; same-second backups get `.1`, none overwritten |
| Codex odd names, trailing comments, `command =` inside a multiline string (rt12) | wrap and unwrap correct |
| JSONC string contents with `//`, `,}` | strip_jsonc unit-tested, kept |
| lock | state loaded after the lock is taken |
| symlink / junction, fuzzing, real concurrent writers | not tested (see method note) |
