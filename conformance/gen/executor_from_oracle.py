"""Check conformance/vectors/executor/*.json against the frozen oracle and record where it differs.

`input` and `expected` of each executor vector come from the Rust design table
(`crates/dos-core-adapter/src/areas/executor_table.rs`, the refusal codes of
design/pep.md); the oracle has no such codes, so it cannot be the author of `expected`.
This script runs every vector's input through the oracle's own PEP,
`decision_os_min/execute.py` `Executor.execute`, using the translation documented in
`conformance/adapters/oracle-decision-os-min/executor_area.py` (the same code the oracle
adapter runs in CI), and then:

  * the oracle answers `expected`: no `oracle_expected` is written;
  * the oracle answers something else: `oracle_expected` is set to the oracle's answer
    and `divergence` to the reason in DIVERGENCE below. A difference without a written
    reason is an error, so a new disagreement cannot be recorded silently.

Vectors are append-only once committed: an `oracle_expected` already on disk that differs
from the oracle's answer now is an error, never a rewrite.

Run:  python -B -I conformance/gen/executor_from_oracle.py [--check]
--check writes nothing and fails if any file would change. Does not write into oracle/.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "conformance" / "vectors" / "executor"
AREA_PY = ROOT / "conformance" / "adapters" / "oracle-decision-os-min" / "executor_area.py"
SOURCE = (
    "expected: design/pep.md refusal table (Rust codes); run against oracle "
    "decision_os_min/execute.py Executor by conformance/gen/executor_from_oracle.py"
)

_STRICTER = "The Rust PEP refuses and the oracle runs the effect: "
_BOTH_REFUSE = "Both refuse and neither runs the effect; the oracle reports it as {}: "

DIVERGENCE = {
    # Rust refuses, the oracle runs the effect (the check does not exist in the oracle).
    "bad-kid": _STRICTER + "the oracle decision has no `kid`; the Rust PEP requires a 32-hex kid.",
    "bad-version": _STRICTER + "the oracle decision has no version field; the Rust PEP accepts only v=1.",
    "not-yet-valid": _STRICTER + "the oracle has no `issued_at`/not-before check.",
    "token-mismatch": _STRICTER
    + "the oracle Executor takes no presented token; the Rust PEP requires the presented token_id to equal the signed one.",
    "revoked": _STRICTER + "the oracle PEP has no revocation source.",
    "revocation-unavailable": _STRICTER
    + "the oracle PEP has no revocation source, so it cannot fail closed on one.",
    "stale-epoch": _STRICTER + "the oracle PEP has no key epoch.",
    "live-limit-obligation": _STRICTER
    + "the oracle Executor takes no live authority or evaluator verdicts (the kernel composes them before signing); the Rust PEP enforces a live LIMIT's obligation (E14 option 1).",
    # Both run the effect.
    "effect-panicked": "Both run the effect once. A Python effect has no panic distinct from an exception, so the oracle reports effect=error where the Rust PEP reports effect_panicked.",
    # Both refuse; the reason differs.
    "ambiguous-action": _BOTH_REFUSE.format("binding_mismatch")
    + "the oracle fingerprint does not reject capability != tool; the Rust fingerprint refuses it first.",
    "audit-unavailable": _BOTH_REFUSE.format("uncaught:OSError")
    + "the audit write before the effect fails; the oracle lets the sink's exception escape and does not run the effect; the Rust PEP refuses with audit_unavailable.",
    "bad-time": _BOTH_REFUSE.format("uncaught:OverflowError")
    + "the oracle has no time-range check; this run gives it a clock 2^53 ms after the epoch, which Python's datetime cannot hold.",
    "bad-token-id": _BOTH_REFUSE.format("uncaught:ValueError")
    + "the oracle spent store has no invalid-id answer; this run makes the store raise ValueError.",
    "capability-mismatch": _BOTH_REFUSE.format("no_executor")
    + "the oracle binding does not cover decision.capability and it dispatches on it; only `send` is registered, so `other` is not found. The Rust PEP compares decision.capability with the action.",
    "input-too-large": _BOTH_REFUSE.format("bad_signature")
    + "the oracle has no size limit; a 129-hex signature does not verify.",
    "key-store-unavailable": _BOTH_REFUSE.format("bad_signature")
    + "the oracle pins one public key and has no key store; here it has no key, so nothing verifies.",
    "unknown-kid": _BOTH_REFUSE.format("bad_signature")
    + "the oracle pins one public key and has no key store; here it has no key, so nothing verifies.",
    "kid-mismatch": _BOTH_REFUSE.format("bad_signature")
    + "the oracle pins one public key; here it is a different key, so the signature does not verify.",
    "untrusted-key": _BOTH_REFUSE.format("bad_signature")
    + "the oracle has no list of untrusted keys; here it is pinned to the RFC 8032 TEST 1 key, which did not sign the decision.",
    "malformed-action": _BOTH_REFUSE.format("uncaught:AttributeError")
    + "the oracle raises on a non-object action and writes no audit entry (the same kind of unaudited path as KNOWN_GAPS DM-1).",
    "malformed-decision": _BOTH_REFUSE.format("uncaught:AttributeError")
    + "the oracle raises on a non-object decision and writes no audit entry (KNOWN_GAPS DM-1, non-dict decision).",
}

ORDER = ["v", "area", "name", "input", "expected", "oracle_expected", "divergence", "gap", "supersedes", "source"]


def load_area():
    spec = importlib.util.spec_from_file_location("conformance_oracle_executor_area", AREA_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(argv: list[str]) -> int:
    check = "--check" in argv
    area = load_area()
    files = sorted(VECTORS.glob("*.json"))
    if not files:
        print(f"no vectors in {VECTORS}", file=sys.stderr)
        return 1
    bad = changed = same = differ = 0
    for path in files:
        text = path.read_text(encoding="utf-8")
        vec = json.loads(text)
        name = vec["name"]
        got = area.area_executor(vec["input"])
        out = {k: v for k, v in vec.items() if k not in ("oracle_expected", "divergence")}
        if got != vec["expected"]:
            differ += 1
            if name not in DIVERGENCE:
                print(f"{name}: oracle answers {got}, expected {vec['expected']}, and no reason is written", file=sys.stderr)
                bad += 1
                continue
            if "oracle_expected" in vec and vec["oracle_expected"] != got:
                print(f"{name}: REFUSING to change oracle_expected {vec['oracle_expected']} to {got}", file=sys.stderr)
                bad += 1
                continue
            out["oracle_expected"] = got
            out["divergence"] = DIVERGENCE[name]
        else:
            same += 1
            if "oracle_expected" in vec:
                print(f"{name}: oracle now agrees with expected but the file records oracle_expected", file=sys.stderr)
                bad += 1
                continue
        out["source"] = SOURCE
        unknown = set(out) - set(ORDER)
        if unknown:
            print(f"{name}: unknown fields {sorted(unknown)}", file=sys.stderr)
            bad += 1
            continue
        new = json.dumps({k: out[k] for k in ORDER if k in out}, ensure_ascii=True, indent=2) + "\n"
        if new != text:
            changed += 1
            if check:
                print(f"{name}: would change", file=sys.stderr)
            else:
                path.write_text(new, encoding="utf-8", newline="\n")
    stale = set(DIVERGENCE) - {p.stem for p in files}
    for name in sorted(stale):
        print(f"DIVERGENCE names a vector that does not exist: {name}", file=sys.stderr)
        bad += 1
    print(f"{len(files)} vectors: oracle agrees {same}, differs {differ} (each with a reason); {'would change' if check else 'rewritten'} {changed}")
    if bad or (check and changed):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
