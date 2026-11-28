# dos-install red-team fixes (RT-INSTALL-1, 2, 3, 5, 6, 7)

Owner approved ESCALATION.md E11. Branch fix/install (RT-INSTALL-4 already fixed). These deviate from the oracle on purpose.

## What changed
- RT-1/2/3: `entry::wrapped_shape(command, args, binary, how)` needs the exact argv shape (Rust or Python, no loose predicate) AND our launcher: Rust shape needs command == the binary (install, status); uninstall also accepts a file name `decision-os` so a moved binary can still be undone. Python shape needs a python launcher command (python, python3, python3.x, pythonw, py, with optional .exe). Unwrap uses only the exact shapes. Codex uses the same predicate.
- RT-5: only a non-empty string `url`, `serverUrl` or `httpUrl` makes a server remote (JSON and Codex).
- RT-6: JSON configs with a duplicate key in any object are refused (code `duplicate-keys`, status error, bytes untouched), for every action.
- RT-7: config rewrites print numbers as their source lexeme (`pyjson::dumps_raw`); the verify step compares the same way. Non-finite numbers are still refused.

## Evidence
Command: cargo +stable-x86_64-pc-windows-gnu test --offline -p dos-install --test redteam_install
```
test rt1_foreign_command_with_rust_shaped_args_is_not_protected ... ok
test rt12_codex_roundtrip_with_odd_names ... ok
test rt2_loose_python_lookalike_is_wrapped_not_skipped ... ok
test rt11_idempotent_and_backups_never_overwritten ... ok
test rt3_uninstall_does_not_rewrite_command_of_lookalike ... ok
test rt6_duplicate_keys_are_refused_not_silently_dropped ... ok
test rt5_null_url_key_does_not_exempt_stdio_server ... ok
test rt10_hostile_inputs_refuse_and_preserve ... ok
test rt4_restore_exact_rejects_backup_path_escaping_home_backups ... ok
test rt7_non_server_numbers_survive_rewrite ... ok
test rt9_read_only_config_untouched ... ok
test rt8_install_uninstall_after_app_edit_keeps_other_content ... ok
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.29s
```
Other targets: unit tests 18 passed, props 4 passed. Vectors test: 109 vectors, 6 old ones fail (below), the 7 new ones pass.

## Existing vectors that encode the old behaviour (NOT edited)
- json-wrapped-without-original-command, codex-wrapped-without-original-command (loose predicate)
- json-duplicate-keys, json-duplicate-keys-app-edit (duplicates collapsed)
- json-numbers-python-format (floats reprinted in Python format)
- json-remote-entries-untouched (entry n with "url": null treated as remote)

## New vectors (oracle_expected holds the oracle behaviour)
json-wrapped-lookalike-without-original-command, codex-wrapped-lookalike-uninstall-ignored, json-duplicate-keys-refused, json-numbers-lexemes-preserved, json-null-or-empty-url-is-stdio, json-lookalike-shapes-are-wrapped, json-uninstall-ignores-lookalike.

## Not done / open
- The vectors test replays every file, so it stays red until the main session decides how a new vector supersedes an old one (runner change or spec change). I did not touch the runner.
- Number lexemes with an exponent are kept digit for digit but serde_json normalizes the exponent marker (1E5 becomes 1e+5); the value is identical.
- src/tests unit tests in entry.rs and tests/props.rs were adapted to the new wrapped_shape signature (loose-shape unit test replaced by a lookalike test).
- clippy: 5 errors remain, all in code this change did not touch (collapsible_if x2, map_or in truthy, too_many_arguments, result_large_err); they come from the newer local clippy.
