# Finding DEC-FF-01: balanced profile auto-allows free-form executable input through a read-named tool

Found by: an end-to-end attack on a test server (reported by the lead, 2026-12-25). Recorded and
fixed on branch `fix/classify-freeform` (base `origin/rust/integrate` ad3bda0).

| id | sev | summary | test |
|---|---|---|---|
| DEC-FF-01 | S1 (fail-open; the lead may rate it S0, see below) | `classify_tool` decides read/write from the tool NAME and hints only. `query_database {"sql": "DROP TABLE users"}` has the read verb `query`, so the balanced profile (`eval.rs` `Profile::Balanced if kind == ToolKind::Read => Decision::Allow`) ALLOWs it without asking. On the test server the whole table was dropped. Same in the oracle (`policy.py` `evaluate`: `decision = "allow" if kind == "read"`), so no oracle-generated vector could catch it. | `crates/dos-decision/tests/freeform_input.rs` (6 of 9 tests fail on ad3bda0); vectors `conformance/vectors/policy/evaluate-freeform-*.json`, `pdp-freeform-*.json` |

Not previously recorded: `spec/KNOWN_GAPS.md`, `findings/decision-redteam.md` (its negative result
"tool-name classification: write verb wins over read and hints; not bypassed in reading" covers
only name-vs-hint precedence, not arguments) and `ESCALATION.md` E11 do not mention it.

Severity: S1 because it is a fail-open on an ambiguous input (a name that says "read" with an
argument that can do anything). It is an effect without the approval a state-changing call needs
under balanced; if the owner reads balanced's promise ("read-only tools run, everything else
asks") as an authority guarantee, it is S0 (bypass). Owner question in ESCALATION.md E44.

## Root cause

The tool name is chosen by the MCP server and describes the tool's intent, not what a given call
does. A tool that takes free-form executable input (SQL, a shell command, a script, an expression)
can do anything that language can do, whatever its name says. `hint:readonly` (an MCP annotation)
is also chosen by the server, so it cannot vouch for such input either.

## Fix (deliberate divergence from the oracle, ESCALATION.md E44)

In `evaluate` (not `classify_tool`, whose oracle-facing answer and `classify` vectors stay
unchanged), a strictly narrowing step before the profile fallback: under `balanced`, a tool
classified `read` (by name or by `hint:readonly`) whose arguments contain a free-form key ASKS
instead of being allowed. Reason text: `balanced profile asks for read-only tools given free-form
executable input (<token>)`, where `<token>` is a constant from the list below (never caller text).
Unchanged: the purpose (`profile:balanced:read`, bound into the action fingerprint), deny rules,
allow/ask rules, learned choices, the `open` and `strict` profiles, write and unclassified tools,
and the static check (`tools/list`, no arguments). It never turns an Ask or Deny into an Allow.

### Definition of "free-form"

An argument object has free-form executable input when ANY object key at ANY depth (objects and
arrays of objects are walked with an explicit stack; the value is not inspected) matches:

1. Split the key like a tool name (`tool_tokens`: camelCase boundary, then lower case, then split
   on everything outside `[a-z0-9]`, so `_`, `-`, `.`, spaces). Strip trailing digits from each
   token (`query2`, `cmd1`). The key is free-form if a token equals one of:
   `query`, `queries`, `command`, `commands`, `cmd`, `cmdline`, `script`, `scripts`,
   `statement`, `statements`, `stmt`, `shell`, `eval`, `exec`, `code`, `expression`, `expr`,
   `program`, `cypher`, `graphql`, `sparql`.
2. Or a token CONTAINS `sql`, which includes the token `sql` itself (`SQLQuery` is one token
   `sqlquery`; `mysqlstatement`, `rawsql`). `sql` is therefore not repeated in list 1 (it would
   be an equivalent mutant there).

Why these words:
- `sql`, `query`/`queries`, `statement(s)`/`stmt`: the argument names used by database tools
  (the reference sqlite MCP server's `read_query {query}`, postgres-style `query {sql}`, JDBC/
  DB-API "statement"). A read-named database tool is exactly the attack.
- `command(s)`/`cmd`/`cmdline`, `shell`, `exec`, `eval`: shell and process execution, the most
  common free-form argument in agent tools (`run_command {command}`, `terminal {cmd}`).
- `script(s)`, `code`, `program`, `expression`/`expr`: interpreters (JS/Python snippets,
  browser `evaluate`, notebook cells, jq/JSONata/CEL expressions).
- `cypher`, `graphql`, `sparql`: query languages with write forms (`CREATE`/`DELETE`, GraphQL
  mutations, SPARQL `UPDATE`) that read-named tools forward verbatim.
- Token match, not whole-key match: `raw_sql`, `sqlQuery`, `shell-command`, `db.query`,
  `python_code`, `jsExpr` all carry the same input. Infix only for `sql`: it is a rare trigram in
  ordinary keys, while other words occur inside harmless ones (`description` holds `script`,
  `codename` holds `code`, `transcript` holds `script`); those stay allowed and a test pins it.
- The key alone decides (also `null`, `""`, `0`): the decision must not depend on parsing a
  language (a SQL `SELECT` can still write through functions, `INTO`, `COPY`, `ATTACH`, stacked
  statements), and deciding on the value would be a deny-list.
- Nested keys and arrays: tools wrap their input (`{"params": {"query": ...}}`, batch arrays).

Cost (accepted, narrowing only): read tools with ordinary keys that contain a listed token now
ask under balanced, for example `search {query}`, `search_web {search_query}`,
`get_country {country_code}`, `lookup {zip_code}`, `get_cron {cron_expression}`,
`connect {mysql_host}`. The owner restores any of them with an explicit allow rule
(`[[rule]] tool = "search_web" decision = "allow"`), which comes before the profile.

## Not covered (open)

- Free-form input under a key that is not in the list: `q`, `input`, `text`, `body`, `filter`
  (a MongoDB `$where` holds JavaScript), `args`, `params` as a plain string, `pipeline`
  (`$out`/`$merge` write), `url` (a `javascript:` or a GET with side effects), `path` to a
  script that the tool then runs. Also keys in a non-Latin alphabet, and positional arrays
  (`["DROP TABLE t"]`, no key at all).
- Tools whose effect is not visible in the arguments at all (a `get_*` that writes; a read tool
  on an MCP server that lies). The name heuristic is a convenience, not an authority: only an
  explicit rule or `strict` gives a guarantee.
- The `open` profile allows everything by design and is unchanged.
- A learned "always allow" for such a tool keeps allowing it (a human chose it; unchanged).
- Observe mode in `authority_verdict` (the oracle PDP path) still turns the Ask into an Allow
  with an "observe: would ask" reason, as for every other Ask (vector
  `pdp-freeform-drop-table-observe`); the gateway engine's observe mode does not lift it.
- No Lean model or proof covers the profile fallback (the decision crate has tests and vectors
  only).
