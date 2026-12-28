# Design: free-form executable input is never auto-allowed as a read (DEC-FF-01)

**Revision 2 (owner decision on E44, 2026-12-25):** the chosen place stays the narrowing step
in `evaluate`, but the test is an allow-list: a balanced read runs only when every argument key
is known to be safe, with a value of that key's kind; anything else asks, and the PDP's observe
mode does not lift that ask. The list and reasons are in `findings/decision-freeform.md`. The
key deny-list below is revision 1, kept for the record.

## Goal

Under the balanced profile, a tool classified `read` (by its name or by `hint:readonly`) must
not run without approval when its arguments carry free-form executable input. Plain reads
(`read_file`, `list_dir`, `get_*` with ordinary arguments) keep running. Never widen an allow.
Finding: `findings/decision-freeform.md`. Escalation: `ESCALATION.md` E44.

## Two approaches

1. Change `classify_tool` to look at arguments (a free-form key makes the tool `write`).
   Rejected: `classify_tool` is oracle-facing (the `classify` conformance op and its vectors
   compare it to the Python oracle), it has no arguments in the static check, and `write`
   would also change the purpose (`profile:balanced:write`) that is bound into the action
   fingerprint and checked by the PDP (`action_purpose`).
2. **Chosen:** a narrowing step in `evaluate`, just before the profile fallback: if the profile
   is balanced, the kind is `read` and `freeform_input(args)` finds a key, return Ask with the
   same purpose and a reason naming the matched token. Everything earlier (deny, learned,
   allow/ask rules) is untouched, so the only possible change is balanced's Allow becoming Ask.

## Failure modes (each must refuse, here: ask)

- Key spelled differently (camelCase, kebab, dotted, upper case, trailing digits, `sql` glued
  into one token): normalised by `tool_tokens`, digit strip, `sql` infix.
- Key nested in objects or arrays of objects, or later in the object, or duplicated: walked
  with an explicit stack (no recursion, so a 100k-deep value cannot overflow).
- Empty or non-string value: the key alone decides.
- `hint:readonly` from the server: does not exempt.
- Static check (`tools/list`, no arguments): cannot see arguments, keeps the oracle answer;
  the call itself is decided again with its arguments.
- Not refused (documented residual gap): free-form input under an unlisted key.

## Test plan

New file `crates/dos-decision/tests/freeform_input.rs` (fails on the base, see status), the
existing dos-decision tests and policy vectors unchanged and green, 19 new policy vectors
(divergences carry `oracle_expected` and `divergence`), the generator cross-checks every case
against a Python statement of the rule, clippy `-D warnings`, fmt, and a hand mutation run in
which every part of the new rule must be killed.
