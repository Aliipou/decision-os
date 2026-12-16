# RFC process: versioning, public proposals, the entrenched core

Applies to every change of the decision semantics, the derived policy layer and the federation
rules. Design: `design/amendment.md`, `design/federation.md`. Decision E42 (PROVISIONAL).

## 1. What can change, and how

| Change | Path | Who decides | Effect on identity |
|---|---|---|---|
| New theorem, new definition, new witness (conservative extension of Formal Core v2) | PR + `scripts/entrenched_gate.py update-inventory` | ordinary review | constitution hash unchanged |
| Derived policy: denies, vote rules, commons, floor additions, notice period | signed amendment bundle (`dos-amendment/v1`) | k-of-n proposers, vested owners where their grants are reduced, k-of-n witness runners | policy version + 1; constitution unchanged |
| Entrenched declaration (veto clauses, veto-reason list, rights non-votability, decision function, handshake and scope rules, axiom ceiling) | core RFC, then `entrenched_gate.py pin --rfc RFC-NNNN` | the owner only | **new constitution hash**: a new constitution, peers on the old one refuse it |
| New axiom | not possible | nobody | the gate's ceiling is fixed in the gate itself |

The core is closed in the theory's sense: a core RFC does not amend the old constitution, it
founds a new one (J7-12: "amendment = new fork/new identity"). Members of the old one keep it;
nobody is moved without their own new pledge (design/federation.md section 4).

## 2. Proposals are public

1. Write `rfcs/RFC-NNNN-<slug>.md` (number = next free; never reused): motivation, the exact
   change (for a derived change: the bundle's `changes`), which theorems it relies on, which
   owners' grants it reduces, the class (tightening or loosening) and the earliest
   `not_before`.
2. Open a PR with only that file. The PR date is the public notice; the instance records the
   bundle hash in its notice log at the same time (`first_seen`).
3. Loosening: the notice period of the current policy (at least 7 days) runs from the notice,
   not from the bundle's own `proposed_at`. Tightening may take effect at once.
4. A core RFC additionally states the inconsistency it fixes or the right it protects (J4-30)
   and the Lean proof that the replacement is consistent (the gate's `check` on the new pin).

## 3. Versioning

- **Constitution**: identified only by its hash (`formal/core-v2/CONSTITUTION`). Human names
  (`core-v2`) are labels. `pinned_by` in the lock names the RFC that pinned it
  (`RFC-0000-genesis` for the first).
- **Derived policy**: an integer version, +1 per verified bundle, and the policy hash
  (SHA-256 of its JCS). A bundle names both its base hash and base version.
- **Wire formats**: `dos-<thing>/vN` in a `format` field; a reader refuses any other version.
- **Inventory**: grows with each conservative extension; never part of the hash.

## 4. Gates

- CI `entrenched` job: `python3 scripts/entrenched_gate.py check` and the mutant script.
- Runtime: `dos_govern::amend::verify` for every bundle; the handshake refuses peers on another
  constitution.
- Review: a PR that changes `entrenched.lock.json` or `CONSTITUTION` is a core RFC and needs the
  owner (ESCALATION E-G1 asks to make these paths code-owned).