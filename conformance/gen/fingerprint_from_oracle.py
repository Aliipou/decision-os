"""Generate conformance/vectors/fingerprint/*.json from the frozen oracle (E13, 2026-12-02).

Each case is an action given as JSON text. It is computed twice: by the oracle
(`json.loads` then `decision_os_min.kernel.action_fingerprint`) and by an independent
model of the spec written below (strict I-JSON parse, the field rules of
`crates/dos-core/src/fingerprint.rs`, RFC 8785 JCS, SHA-256). `expected` is the spec
model. When the oracle differs, its answer is recorded as `oracle_expected` and the case
must name why (`gap` and/or `divergence`); an undocumented divergence is an error.

Vectors are append-only: an existing file with different content is an error, never
overwritten.

  python -I -B conformance/gen/fingerprint_from_oracle.py            write new vectors
  python -I -B conformance/gen/fingerprint_from_oracle.py --check    CI: recompute every
      vector from the oracle, require the committed files to match byte for byte and the
      area to hold only generated files; write nothing
  either mode then runs a random differential (default 20000 actions over ASCII strings
  and integers, where KNOWN_GAPS DM-2 does not apply): oracle and spec model must agree.
  --random N changes the count.

Needs the oracle's import dependencies (cryptography). Does not write into oracle/.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True  # never leave __pycache__ inside oracle/
if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(0)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "oracle" / "decision-os-min"))

import importlib  # noqa: E402

kernel = importlib.import_module("decision_os_min.kernel")

OUT = ROOT / "conformance" / "vectors" / "fingerprint"


# --- oracle -----------------------------------------------------------------
def oracle_answer(action_json: str) -> dict:
    """What the oracle does with this action text (same as the oracle adapter)."""
    try:
        return {"ok": kernel.action_fingerprint(json.loads(action_json))}
    except Exception:  # the oracle has no refusal codes for this: it raises
        return {"error": "oracle_exception"}


# --- spec model, independent of the oracle and of the Rust code -------------
class Malformed(Exception):
    pass


class Ambiguous(Exception):
    pass


MAX_SAFE = 2**53 - 1
MAX_DEPTH = 128


def es_number(x: float) -> str:
    """ECMAScript Number::toString (RFC 8785 section 3.2.2.3)."""
    if x != x or x in (float("inf"), float("-inf")):
        raise Malformed("non-finite")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    mant, _, exp = repr(abs(x)).partition("e")
    whole, _, frac = mant.partition(".")
    digits = whole + frac
    n = len(whole) + (int(exp) if exp else 0)
    while digits.startswith("0"):
        digits, n = digits[1:], n - 1
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    es = ("+" if e > 0 else "-") + str(abs(e))
    if k == 1:
        return sign + digits + "e" + es
    return sign + digits[0] + "." + digits[1:] + "e" + es


def _is_nonchar(c: str) -> bool:
    o = ord(c)
    return 0xFDD0 <= o <= 0xFDEF or (o & 0xFFFE) == 0xFFFE


def _check_text(s: str) -> str:
    for c in s:
        if 0xD800 <= ord(c) <= 0xDFFF or _is_nonchar(c):
            raise Malformed("lone surrogate or noncharacter")
    return s


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        _check_text(k)
        if k in out:
            raise Malformed("duplicate key")
        out[k] = v
    return out


def _int(s: str) -> float:
    f = float(s)
    if s != "-0" and es_number(f) != s:
        raise Malformed("unsafe integer")
    return f


def _float(s: str) -> float:
    f = float(s)
    es_number(f)  # refuses an overflow to infinity
    return f


def _const(name: str):
    raise Malformed(f"non-JSON constant {name}")


def _depth_and_strings(v, depth: int = 0) -> None:
    if isinstance(v, (dict, list)):
        if depth >= MAX_DEPTH:
            raise Malformed("depth")
        for x in v.values() if isinstance(v, dict) else v:
            _depth_and_strings(x, depth + 1)
    elif isinstance(v, str):
        _check_text(v)


def strict_parse(text: str):
    if text.startswith("﻿"):
        raise Malformed("bom")
    try:
        v = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_int=_int,
            parse_float=_float,
            parse_constant=_const,
        )
    except (ValueError, RecursionError) as e:
        if isinstance(e, Malformed):
            raise
        raise Malformed(str(e)) from e
    _depth_and_strings(v)
    return v


def jcs(v) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, float):
        return es_number(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v[k]) for k in keys) + "}"
    raise Malformed(f"type {type(v).__name__}")


def _opt_str(obj: dict, key: str) -> str:
    v = obj.get(key)
    if v is None:
        return ""
    if not isinstance(v, str):
        raise Malformed(key)
    return v


def spec_fingerprint(action_json: str) -> str:
    a = strict_parse(action_json)
    if not isinstance(a, dict):
        raise Malformed("not an object")
    actor = _opt_str(a, "actor")
    purpose = _opt_str(a, "action_purpose")
    capability = _opt_str(a, "capability")
    tool = _opt_str(a, "tool")
    nonce = _opt_str(a, "nonce")
    aref = _opt_str(a, "action_ref")
    labels = a.get("data_labels")
    if labels is None:
        labels = []
    if not isinstance(labels, list) or not all(isinstance(x, str) for x in labels):
        raise Malformed("data_labels")
    payload = a.get("payload")
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        raise Malformed("payload")
    derived = "tool:" + tool
    if capability and tool and capability != derived:
        raise Ambiguous
    normalized = {
        "actor": actor,
        "capability": capability or derived,
        "action_purpose": purpose,
        "data_labels": sorted(labels),
        "action_ref": nonce or aref,
        "payload": payload,
    }
    return hashlib.sha256(jcs(normalized).encode("utf-8")).hexdigest()


def spec_answer(action_json: str) -> dict:
    try:
        return {"ok": spec_fingerprint(action_json)}
    except Malformed:
        return {"error": "malformed_action"}
    except Ambiguous:
        return {"error": "ambiguous_action"}


# --- cases ------------------------------------------------------------------
PEP = "crates/dos-pep/tests/common ACTION"
FP = "crates/dos-core/src/fingerprint.rs"
KER = "oracle kernel.action_fingerprint"
DM2 = "DM-2"
TYPING = (
    "the oracle fingerprints whatever json.loads returns (no type checks, `x or default`); "
    "the spec refuses a field of the wrong type as malformed_action"
)
ESC = "the oracle hashes json.dumps output with ASCII escaping (\\uXXXX); JCS writes UTF-8"


def o(**kw) -> str:
    return json.dumps(kw, separators=(",", ":"), ensure_ascii=False)


BASE = '{"actor":"alice","tool":"send","action_purpose":"support","data_labels":["b","a"],"nonce":"n1","payload":{"to":"x","amt":5}}'

# (name, action_json, source, gap, divergence). gap/divergence only where the oracle differs.
CASES: list[tuple[str, str, str, str | None, str | None]] = [
    ("pep-test-action", BASE, PEP, None, None),
    ("pep-test-action-reordered", '{"payload":{"amt":5,"to":"x"},"nonce":"n1","data_labels":["a","b"],"action_purpose":"support","tool":"send","actor":"alice"}', "key order and label order do not matter", None, None),
    ("empty-object", "{}", KER + ": every field defaults", None, None),
    ("tool-only", o(tool="send"), FP + ": capability tool:<tool>", None, None),
    ("tool-plus-unknown-fields", o(tool="send", extra=1, note="x"), "unknown fields are not bound", None, None),
    ("capability-only", o(capability="tool:send"), FP, None, None),
    ("capability-matches-tool", o(capability="tool:send", tool="send"), FP, None, None),
    ("capability-tool-mismatch", o(capability="tool:delete", tool="send"), FP + ": ambiguous_action", None, "the oracle binds the capability and ignores the disagreeing tool; the spec refuses (row 12 of design/pep.md)"),
    ("capability-non-tool-with-tool", o(capability="db:read", tool="read"), FP + ": ambiguous_action", None, "the oracle binds db:read and ignores tool; the spec refuses"),
    ("capability-non-tool-alone", o(capability="db:read"), FP, None, None),
    ("capability-empty-falls-back", o(capability="", tool="send"), KER + ": `capability or tool:<tool>`", None, None),
    ("capability-null-falls-back", '{"capability":null,"tool":"send"}', KER, None, None),
    ("capability-and-tool-empty", o(capability="", tool=""), "derived capability is the bare prefix tool:", None, None),
    ("nonce-wins-over-action-ref", o(tool="t", nonce="n", action_ref="r"), KER + ": nonce or action_ref", None, None),
    ("action-ref-only", o(tool="t", action_ref="r"), KER, None, None),
    ("nonce-empty-falls-back", o(tool="t", nonce="", action_ref="r"), KER, None, None),
    ("nonce-null-falls-back", '{"tool":"t","nonce":null,"action_ref":"r"}', KER, None, None),
    ("labels-sorted", o(tool="t", data_labels=["a", "b", "c"]), KER + ": sorted labels", None, None),
    ("labels-reversed", o(tool="t", data_labels=["c", "b", "a"]), "same fingerprint as labels-sorted", None, None),
    ("labels-duplicates-kept", o(tool="t", data_labels=["a", "a"]), "duplicates are not removed", None, None),
    ("labels-empty", o(tool="t", data_labels=[]), KER, None, None),
    ("labels-null", '{"tool":"t","data_labels":null}', KER + ": `data_labels or []`", None, None),
    ("labels-mixed-types", '{"tool":"t","data_labels":[1,"a"]}', FP, None, "the oracle's sorted() raises TypeError on int vs str"),
    ("labels-integers", '{"tool":"t","data_labels":[2,1]}', FP, None, TYPING),
    ("labels-string", '{"tool":"t","data_labels":"ba"}', FP, None, TYPING + " (sorted('ba') is a list of letters)"),
    ("payload-missing", o(tool="t"), KER + ": payload or {}", None, None),
    ("payload-null", '{"tool":"t","payload":null}', "same as payload-missing", None, None),
    ("payload-empty", o(tool="t", payload={}), "same as payload-missing", None, None),
    ("payload-array", '{"tool":"t","payload":[]}', FP, None, TYPING + " ([] or {} is {})"),
    ("payload-zero", '{"tool":"t","payload":0}', FP, None, TYPING + " (0 or {} is {})"),
    ("payload-string", '{"tool":"t","payload":"x"}', FP, None, TYPING),
    ("payload-nested-key-order", '{"tool":"t","payload":{"b":{"y":[1,{"q":true,"p":null}],"x":false},"a":"s"}}', "JCS sorts nested keys", None, None),
    ("payload-control-chars", o(tool="t", payload={"m": "a\nb\t\"\\\u0001\u001f"}), "JCS string escapes equal json.dumps for these", None, None),
    ("payload-del-char", o(tool="t", payload={"m": "a\u007fb"}), "RFC 8785 3.2.2.2: U+007F is written as itself", DM2, "json.dumps with ensure_ascii escapes U+007F as \\u007f"),
    ("payload-non-ascii-value", o(tool="t", payload={"m": "héllo"}), "RFC 8785 3.2.2.2", DM2, ESC),
    ("payload-non-ascii-key", o(tool="t", payload={"é": 1, "z": 2}), "RFC 8785 3.2.3", DM2, ESC),
    ("payload-utf16-key-order", o(tool="t", payload={"｡": 1, "\U0001F600": 2}), "RFC 8785 3.2.3: keys sort by UTF-16 code units", DM2, ESC + "; and Python sorts keys by code point, JCS by UTF-16"),
    ("actor-non-ascii", o(actor="Åsa", tool="t"), "RFC 8785", DM2, ESC),
    ("labels-non-ascii", o(tool="t", data_labels=["é", "z", "a"]), "labels sort by code point in both", DM2, ESC),
    ("payload-float-integral", '{"tool":"t","payload":{"n":1.0}}', "RFC 8785 3.2.2.3: 1.0 is 1", DM2, "the oracle writes Python float repr 1.0"),
    ("payload-int-one", '{"tool":"t","payload":{"n":1}}', "same fingerprint as payload-float-integral in the spec", None, None),
    ("payload-float-tenth", '{"tool":"t","payload":{"n":0.1}}', "RFC 8785 3.2.2.3", None, None),
    ("payload-float-1e21", '{"tool":"t","payload":{"n":1e21}}', "RFC 8785 3.2.2.3: exponent form from 1e21", None, None),
    ("payload-float-1e20", '{"tool":"t","payload":{"n":1e20}}', "RFC 8785 3.2.2.3: integer form below 1e21", DM2, "the oracle writes Python repr 1e+20; JCS writes 100000000000000000000"),
    ("payload-float-1e-7", '{"tool":"t","payload":{"n":1e-7}}', "RFC 8785 3.2.2.3", DM2, "the oracle writes 1e-07; JCS writes 1e-7"),
    ("payload-negative-zero", '{"tool":"t","payload":{"n":-0.0}}', "RFC 8785: -0 is 0", DM2, "the oracle writes -0.0"),
    ("payload-int-max-safe", '{"tool":"t","payload":{"n":9007199254740991}}', "2^53-1 is exact", None, None),
    ("payload-int-unsafe", '{"tool":"t","payload":{"n":9007199254740993}}', "spec/canon.md: an integer literal that would be rounded is refused", DM2, "the oracle hashes the exact Python int"),
    ("payload-nan", '{"tool":"t","payload":{"n":NaN}}', "spec/canon.md: non-finite refused", DM2, "json.loads accepts NaN and json.dumps writes it"),
    ("payload-overflow", '{"tool":"t","payload":{"n":1e400}}', "spec/canon.md: overflow to infinity refused", DM2, "json.loads gives inf and json.dumps writes Infinity"),
    ("payload-duplicate-key", '{"tool":"t","payload":{"a":1,"a":2}}', "spec/canon.md: duplicate names refused", DM2, "json.loads keeps the last value"),
    ("top-duplicate-actor", '{"actor":"alice","actor":"mallory","tool":"t"}', "spec/canon.md: duplicate names refused", DM2, "json.loads keeps the last value: the binding names mallory"),
    ("payload-depth-129", '{"tool":"t","payload":' + '{"a":' * 128 + "1" + "}" * 128 + "}", "spec/canon.md MAX_DEPTH 128", None, "the oracle has no depth limit"),
    ("payload-depth-128", '{"tool":"t","payload":' + '{"a":' * 127 + "1" + "}" * 127 + "}", "spec/canon.md MAX_DEPTH 128 (accepted)", None, None),
    ("actor-integer", '{"actor":5,"tool":"t"}', FP, None, TYPING),
    ("actor-null", '{"actor":null,"tool":"t"}', FP + ": null is the empty string", None, "the oracle binds JSON null for the actor (get('actor', '') returns None)"),
    ("purpose-null", '{"action_purpose":null,"tool":"t"}', FP + ": null is the empty string", None, "the oracle binds JSON null for the purpose"),
    ("tool-integer", '{"tool":5}', FP, None, TYPING + " (capability tool:5)"),
    ("nonce-integer", '{"tool":"t","nonce":5}', FP, None, TYPING),
    ("capability-boolean", '{"capability":true}', FP, None, TYPING),
    ("not-an-object", "[]", FP, None, "the oracle raises AttributeError"),
    ("not-json", "{", "spec/canon.md: syntax", None, "the oracle raises JSONDecodeError"),
    ("leading-bom", "﻿{}", "spec/canon.md: leading BOM refused", None, "json.loads raises on a BOM"),
    ("trailing-data", "{} {}", "spec/canon.md: trailing data", None, "json.loads raises on extra data"),
]


def build() -> list[dict]:
    names = [c[0] for c in CASES]
    if len(names) != len(set(names)):
        raise SystemExit("duplicate case name")
    out = []
    for name, text, source, gap, div in CASES:
        expected = spec_answer(text)
        oracle = oracle_answer(text)
        vec = {
            "v": 1,
            "area": "fingerprint",
            "name": name,
            "input": {"op": "fingerprint", "action_json": text},
            "expected": expected,
        }
        if oracle != expected:
            if not (gap or div):
                raise SystemExit(f"undocumented divergence in {name}: spec {expected}, oracle {oracle}")
            vec["oracle_expected"] = oracle
            if gap:
                vec["gap"] = gap
            if div:
                vec["divergence"] = div
        elif gap or div:
            raise SystemExit(f"{name}: documented as divergent but the oracle agrees ({oracle})")
        vec["source"] = source
        out.append(vec)
    return out


def text_of(vec: dict) -> str:
    return json.dumps(vec, ensure_ascii=True, indent=2) + "\n"


def random_differential(n: int) -> None:
    rng = random.Random(20261202)
    ascii_ = [chr(c) for c in range(32, 127)]

    def s() -> str:
        return "".join(rng.choice(ascii_) for _ in range(rng.randint(0, 6)))

    def val(d: int):
        r = rng.random()
        if d > 3 or r < 0.3:
            return rng.choice([s(), rng.randint(-MAX_SAFE, MAX_SAFE), rng.randint(-9, 9), True, False, None])
        if r < 0.6:
            return [val(d + 1) for _ in range(rng.randint(0, 3))]
        return {s(): val(d + 1) for _ in range(rng.randint(0, 3))}

    def maybe(obj: dict, key: str, gen, null_ok: bool) -> None:
        r = rng.random()
        if r < 0.6:
            obj[key] = gen()
        elif r < 0.75 and null_ok:
            obj[key] = None

    bad = compared = 0
    for _ in range(n):
        a: dict = {}
        maybe(a, "actor", s, False)
        maybe(a, "action_purpose", s, False)
        tool = s()
        if rng.random() < 0.7:
            a["tool"] = tool
        r = rng.random()
        if r < 0.2:
            a["capability"] = "tool:" + tool
        elif r < 0.3:
            a["capability"] = "" if rng.random() < 0.5 else None
        maybe(a, "nonce", s, True)
        maybe(a, "action_ref", s, True)
        maybe(a, "data_labels", lambda: [s() for _ in range(rng.randint(0, 4))], True)
        maybe(a, "payload", lambda: {s(): val(0) for _ in range(rng.randint(0, 4))}, True)
        keys = list(a)
        rng.shuffle(keys)
        text = json.dumps({k: a[k] for k in keys}, separators=(",", ":"))
        spec = spec_answer(text)
        if "ok" not in spec:
            continue
        compared += 1
        if oracle_answer(text) != spec:
            bad += 1
            print(f"DIVERGENCE random {text}: oracle {oracle_answer(text)} spec {spec}")
    if bad:
        raise SystemExit(f"{bad} random divergences")
    if compared < n // 2:
        raise SystemExit(f"random differential compared only {compared} of {n}")
    print(f"random differential: {compared} actions, oracle and spec model agree")


def main(argv: list[str]) -> int:
    check = "--check" in argv
    n = 20000
    if "--random" in argv:
        n = int(argv[argv.index("--random") + 1])
    vecs = build()
    if check:
        bad = 0
        want = {f"{v['name']}.json": text_of(v) for v in vecs}
        have = {p.name for p in OUT.glob("*")} if OUT.is_dir() else set()
        for name in sorted(have - set(want)):
            print(f"not generated by this script: {OUT / name}")
            bad += 1
        for name, text in sorted(want.items()):
            path = OUT / name
            if not path.is_file():
                print(f"missing: {path}")
                bad += 1
            elif path.read_bytes() != text.encode("utf-8"):
                print(f"differs from the oracle-derived value: {path}")
                bad += 1
        if bad:
            raise SystemExit(f"fingerprint vectors: {bad} problems")
        n_div = sum("oracle_expected" in v for v in vecs)
        print(f"fingerprint vectors: {len(vecs)} match the oracle-derived values ({n_div} documented divergences)")
    else:
        OUT.mkdir(parents=True, exist_ok=True)
        written = same = 0
        for vec in vecs:
            text = text_of(vec)
            path = OUT / f"{vec['name']}.json"
            if path.exists():
                if path.read_bytes() != text.encode("utf-8"):
                    raise SystemExit(f"{path} exists with different content (append-only)")
                same += 1
                continue
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            written += 1
        print(f"vectors: {written} written, {same} unchanged, total {written + same}")
    random_differential(n)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
