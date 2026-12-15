import sys, json
sys.path.insert(0, r"C:\Users\admin\dos-wt\pep\oracle\decision-os-min")
import decision_os_min.kernel as k
actions = [
  {},
  {"actor":"a","tool":"t"},
  {"actor":"agent","tool":"send_email","payload":{"to":"bob","amount":100},"nonce":"n-1"},
  {"actor":"agent","capability":"tool:send_email","payload":{"to":"bob"},"action_ref":"r-1"},
  {"actor":"agent","tool":"t","nonce":"n","action_ref":"r"},
  {"actor":"agent","tool":"t","action_ref":"r","data_labels":["pii","b","a"]},
  {"actor":"agent","tool":"t","action_purpose":"billing","payload":{"nested":{"z":[1,2,{"y":None}],"a":True,"b":False}}},
  {"actor":"agent","tool":"t","payload":None},
  {"actor":"agent","tool":"t","payload":{"big":9007199254740991,"neg":-5,"s":"quote\"back\\slash\ttab"}},
  {"actor":"agent","tool":"t","nonce":"","action_ref":"fallback"},
]
out = []
for a in actions:
    out.append({"action": a, "fingerprint": k.action_fingerprint(a)})
open(sys.argv[1], "w", newline="\n").write(json.dumps(out, indent=1, sort_keys=True) + "\n")
