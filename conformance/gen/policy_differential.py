"""Random differential, oracle vs Rust, for the policy area (D-10 retirement evidence).

Recombines the inputs of every `evaluate` and `pdp` case in policy_from_oracle.py (policies,
tools, servers, clients, models, args, hints, learned decisions, actions) into N new cases,
answers each with the oracle (the same OPS the committed vectors use), and writes them as
vectors to OUT_DIR/policy/. CI then runs the Rust adapter over OUT_DIR with the normal runner:
any FAIL is a case where Rust and the oracle answer differently (allow/deny/ask, purpose,
reason, redact, or the error). Nothing is written into conformance/vectors.

    python3 -B -P conformance/gen/policy_differential.py OUT_DIR [N] [SEED]

Lives and dies with the oracle; it is evidence for removing it, not a product path.
"""

from __future__ import annotations

import importlib.util
import json
import random
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("policy_from_oracle", HERE / "policy_from_oracle.py")
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)  # module body builds CASES; main() is not run

out = Path(sys.argv[1]) / "policy"
n = int(sys.argv[2]) if len(sys.argv) > 2 else 20000
rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 20261229)
out.mkdir(parents=True, exist_ok=True)

ev = [inp for _, inp, _ in gen.CASES if inp["op"] == "evaluate"]
pdp = [inp for _, inp, _ in gen.CASES if inp["op"] == "pdp"]


def pool(cases, key):
    seen, vals = set(), []
    for c in cases:
        k = json.dumps(c[key], sort_keys=True)
        if k not in seen:
            seen.add(k)
            vals.append(c[key])
    return vals


EV_KEYS = ["policy", "client", "server", "tool", "model", "args", "hints", "learned"]
EV_POOL = {k: pool(ev, k) for k in EV_KEYS}
PDP_KEYS = ["policy", "action", "learned", "approved"]
PDP_POOL = {k: pool([c for c in pdp if c["policy"] is not None], k) for k in PDP_KEYS}

made = skipped = 0
seen = set()
tries = 0
while made < n and tries < n * 20:
    tries += 1
    if rng.random() < 0.8 and ev:
        base = rng.choice(ev)
        inp = dict(base)
        for k in EV_KEYS:
            if rng.random() < 0.5:
                inp[k] = rng.choice(EV_POOL[k])
    else:
        base = rng.choice([c for c in pdp if c["policy"] is not None])
        inp = dict(base)
        for k in PDP_KEYS:
            if rng.random() < 0.5:
                inp[k] = rng.choice(PDP_POOL[k])
    key = json.dumps(inp, sort_keys=True)
    if key in seen:
        continue
    seen.add(key)
    try:
        expected = gen.OPS[inp["op"]](inp)
    except Exception:  # an input the oracle itself cannot evaluate is not a differential case
        skipped += 1
        continue
    vec = {"v": 1, "area": "policy", "name": f"rand-{made:05d}", "input": inp,
           "expected": expected, "source": "policy_differential.py (oracle answer)"}
    (out / f"rand-{made:05d}.json").write_text(
        json.dumps(vec, ensure_ascii=True, indent=2) + "\n", encoding="utf-8", newline="\n")
    made += 1
print(f"policy differential: {made} cases written, {skipped} skipped (oracle raised), "
      f"{len(ev)} evaluate + {len(pdp)} pdp seeds")
sys.exit(0 if made else 1)
