"""The `executor` area for the decision-os-min oracle (loaded by adapter.py by file path).

Runs the frozen oracle's PEP, `decision_os_min.execute.Executor.execute`, on the same
request the Rust adapter gets (`crates/dos-core-adapter/src/areas/executor.rs`). The
oracle and the Rust PEP do not share a wire format, so each request is translated.
Everything below is translation; whether the effect runs is the oracle's own answer.

Translation (request field -> oracle):
  decision     JSON text, parsed strictly. A JSON object gets `issued_by` set to the
               kernel identity and `token_expires_at` (ISO 8601) from
               `token_expires_at_ms`; the Rust-only fields (`v`, `kid`, `issued_at_ms`,
               `token_expires_at_ms`) stay in the signed object, and the oracle ignores
               them. Any other JSON value is passed through unchanged.
  signature    absent: the oracle kernel's own `_sign` over that object, key seed [7]*32.
               present: passed through as given (it is never a valid oracle signature).
  key          the one public key the oracle Executor is pinned to: trusted -> seed [7]*32,
               other -> seed [8]*32, conformance_test -> the RFC 8032 TEST 1 key,
               unknown and unavailable -> "" (no key).
  spent        first -> InMemorySpentStore; already -> the token pre-spent;
               unavailable -> a store raising SpentStoreUnavailable; invalid -> a store
               raising ValueError (the oracle has no "invalid id" answer).
  audit        ok -> a recording sink; fail -> a sink whose `record` raises OSError.
  effect       ok -> the tool returns; error and panic -> the tool raises (Python has no
               panic distinct from an exception).
  now_unix_ms  the oracle reads `datetime.now(UTC)` in execute.py; for this call only,
               that name is replaced by a clock returning 1970-01-01 + now_unix_ms.
  tools        one tool, named after the action's capability (or `tool:<tool>`).
  Not modelled by the oracle, ignored: token_id (the presented token), authority,
  evaluators, revoked, min_epoch, revocation, prior_now_unix_ms.

Answer: {"ok": {"effect", "outcome_audit", "payload", "tool", "verdict"}} when the tool
ran (`outcome_audit` is true when the oracle wrote its executed=True audit entry, which it
writes before the effect), {"error": "<code>"} when the oracle refused, mapped from its
refusal text by REFUSALS below (unmapped text becomes "oracle:<text>"), and
{"error": "uncaught:<ExceptionType>"} when the oracle raised something other than
ExecutionRefused and the tool did not run.
"""

from __future__ import annotations

import importlib
import json
import sys
import types
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[3]
PKG = ROOT / "oracle" / "decision-os-min" / "decision_os_min"

KEYS = {
    "op", "decision", "action", "token_id", "now_unix_ms", "authority", "evaluators",
    "signature", "key", "revoked", "min_epoch", "revocation", "spent", "audit", "effect",
    "prior_now_unix_ms",
}

RFC8032_TEST1_SECRET = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"


class InvalidInput(Exception):
    pass


def _load_oracle():
    """Import execute.py (and through it kernel.py, spentstore.py, compose.py) as
    written, without running the package __init__, which pulls in the gateway, the
    agent host and the sealed runtime."""
    if "decision_os_min" not in sys.modules:
        pkg = types.ModuleType("decision_os_min")
        pkg.__path__ = [str(PKG)]
        sys.modules["decision_os_min"] = pkg
    execute = importlib.import_module("decision_os_min.execute")
    kernel = importlib.import_module("decision_os_min.kernel")
    spent = importlib.import_module("decision_os_min.spentstore")
    return execute, kernel, spent


_ORACLE = None


def oracle():
    global _ORACLE
    if _ORACLE is None:
        _ORACLE = _load_oracle()
    return _ORACLE


# Oracle refusal text (prefix) -> conformance code. Several Rust codes have no oracle
# counterpart; the oracle refusals with no Rust counterpart keep a code of their own.
REFUSALS = [
    ("decision not authenticated by the kernel", "bad_signature"),
    ("decision is not JSON-round-trippable", "malformed_decision"),
    ("action does not match the authorized decision", "binding_mismatch"),
    ("action nonce/action_ref does not match", "action_ref_mismatch"),
    ("token expired", "expired"),
    ("token missing/invalid expiry", "missing_expiry"),
    ("contained:", "contain_not_allowed"),
    ("no executor registered for tool", "no_executor"),
    ("LIMIT without a transformed_payload", "limit_without_payload"),
    ("payload is not an object", "payload_not_object"),
    ("token_id missing/invalid", "missing_token"),
    ("spent-store unavailable", "spent_store_unavailable"),
    ("token already spent", "already_spent"),
]


def refusal_code(text: str, permitting: set[str]) -> str:
    if text.startswith("verdict ") and text.endswith(": no execution"):
        verdict = text[len("verdict "):-len(": no execution")]
        # For a permitting verdict the oracle refuses here only when token_id is missing.
        return "missing_token" if verdict in permitting else f"verdict_{verdict.lower()}"
    for prefix, code in REFUSALS:
        if text.startswith(prefix):
            return code
    return f"oracle:{text}"


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _no_constants(name):
    raise ValueError(f"non-JSON constant {name}")


def strict_json(text: str):
    return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)


def _int(v) -> int:
    if isinstance(v, bool) or not isinstance(v, int):
        raise InvalidInput
    return v


def _choice(inp, key, allowed, default):
    v = inp.get(key, default)
    if v not in allowed:
        raise InvalidInput
    return v


def _at_ms(ms: int) -> datetime:
    return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=ms)


def area_executor(inp):
    op = inp.get("op") if isinstance(inp, dict) else None
    if op != "execute":
        if not isinstance(op, str):
            raise InvalidInput
        return {"error": "unknown_op"}
    if not set(inp) <= KEYS:
        raise InvalidInput
    for k in ("decision", "action", "token_id"):
        if not isinstance(inp.get(k), str):
            raise InvalidInput
    now_ms = _int(inp.get("now_unix_ms"))
    key_mode = _choice(
        inp, "key", {"trusted", "unavailable", "unknown", "conformance_test", "other"}, "trusted"
    )
    spent_mode = _choice(inp, "spent", {"first", "already", "unavailable", "invalid"}, "first")
    audit_mode = _choice(inp, "audit", {"ok", "fail"}, "ok")
    effect_mode = _choice(inp, "effect", {"ok", "error", "panic"}, "ok")
    if "signature" in inp and not isinstance(inp["signature"], str):
        raise InvalidInput

    execute, kernel, spentstore = oracle()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    try:
        decision = strict_json(inp["decision"])
        action = strict_json(inp["action"])
    except ValueError:
        return {"error": "adapter:not_json"}

    if isinstance(decision, dict):
        decision = dict(decision)
        decision["issued_by"] = kernel.KERNEL_IDENTITY
        exp = decision.get("token_expires_at_ms")
        if isinstance(exp, int) and not isinstance(exp, bool):
            try:
                decision["token_expires_at"] = _at_ms(exp).isoformat()
            except OverflowError:
                pass

    signer = Ed25519PrivateKey.from_private_bytes(bytes([7] * 32))
    k = kernel.Kernel({}, signer)
    if "signature" in inp:
        signature = inp["signature"]
    elif isinstance(decision, dict):
        signature = k._sign(decision)
    else:
        signature = ""

    def pub_of(secret: bytes) -> str:
        return Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes_raw().hex()

    pub = {
        "trusted": k.public_key_hex(),
        "other": pub_of(bytes([8] * 32)),
        "conformance_test": pub_of(bytes.fromhex(RFC8032_TEST1_SECRET)),
    }.get(key_mode, "")

    class FailingStore:
        def __init__(self, exc):
            self.exc = exc

        def try_spend(self, token_id):
            raise self.exc

    if spent_mode == "first":
        store = spentstore.InMemorySpentStore()
    elif spent_mode == "already":
        store = spentstore.InMemorySpentStore()
        tid = decision.get("token_id") if isinstance(decision, dict) else None
        if isinstance(tid, str) and tid:
            store.try_spend(tid)
    elif spent_mode == "unavailable":
        store = FailingStore(spentstore.SpentStoreUnavailable("conformance stimulus"))
    else:
        store = FailingStore(ValueError("conformance stimulus: invalid token id"))

    records = []

    class Sink:
        def record(self, actor, tool, verdict, reason, *, executed=None, payload_digest=None):
            if audit_mode == "fail":
                raise OSError("conformance stimulus: audit unavailable")
            records.append(executed)
            return {}

    ran = {}

    def tool_fn(payload):
        ran["payload"] = payload
        if effect_mode != "ok":
            raise RuntimeError("conformance stimulus: effect failed")
        return "done"

    tools = {}
    if isinstance(action, dict):
        cap = action.get("capability") or f"tool:{action.get('tool', '')}"
        if isinstance(cap, str):
            tools[cap.split("tool:")[-1]] = tool_fn

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return _at_ms(now_ms)

    executor = execute.Executor(pub, Sink(), spent_store=store)
    saved = execute.datetime
    execute.datetime = Clock
    try:
        executor.execute(action, {"decision": decision, "signature": signature}, tools)
        effect = "ok"
    except execute.ExecutionRefused as e:
        if "payload" in ran:
            raise AssertionError("refused after the effect ran") from e
        return {"error": refusal_code(str(e), set(execute.PERMITTING))}
    except Exception as e:  # noqa: BLE001 - the oracle's own failure, reported as data
        if "payload" not in ran:
            return {"error": f"uncaught:{type(e).__name__}"}
        effect = "error"
    finally:
        execute.datetime = saved

    signed = decision if isinstance(decision, dict) else {}
    return {
        "ok": {
            "effect": effect,
            "outcome_audit": True in records,
            "payload": json.dumps(
                ran["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ),
            "tool": str(signed.get("capability")).split("tool:")[-1],
            "verdict": signed.get("verdict"),
        }
    }
