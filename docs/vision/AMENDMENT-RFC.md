# RFC 0001: Amending the theory documents

- Status: draft (proposed 2026-12-15, ws/docs). Not adopted until the owner accepts it.
- Applies to: the theory document ([`THEORY.md`](THEORY.md)), the assumptions register
  ([`../ASSUMPTIONS.md`](../ASSUMPTIONS.md)), the deviations register
  ([`../DEVIATIONS.md`](../DEVIATIONS.md)) and the axiom table
  ([`../AXIOM_TABLE.md`](../AXIOM_TABLE.md)).
- **The general amendment process is `docs/RFC-PROCESS.md`**, written by workstream G (the E42
  amendment gate, notice periods, the pinned axiom inventory in CI, decision and challenge
  rules). It is not merged yet. This RFC does not repeat it; it only adds what is specific to
  the theory documents: their version number, how their changes map onto the classes of
  `RFC-PROCESS.md`, and which statements are entrenched. Where the two disagree,
  `RFC-PROCESS.md` wins and this file is corrected.
- Relies on: E42 (provisional): closed axiom core, conservative extensions only.

## 1. Why the theory documents need this

The book demands a closed core: "no one, at any time, under any pretext ... has the authority
to alter it" (part-3 L1892-1893). It also demands that any departure be challengeable by
anyone (part-6 L3361-3363) and that no change come as "a sudden decree" (part-8 L1185-1189).
The registers are where departures and assumptions are written down, so changes to them must
be public, versioned and traceable to the evidence they cite.

## 2. Versioning

The theory documents carry one version `vMAJOR.MINOR`. The current version is **v0.1**.

- **MINOR** (`v0.1` -> `v0.2`): errata, clarifications, new or reworded assumptions, new or
  changed deviations, new derived rules that are conservative extensions.
- **MAJOR**: any change to the entrenched core (section 4). By E42 that is not an amendment:
  it produces a **different system** with a new constitution hash; old audit chains are not
  continued under it and federations keyed on the old hash do not accept it (J8-08).

Versions below 1.0 signal that the owner has not yet confirmed D1-D5 and E36-E42.

## 3. How document changes map onto the general process

| change to the theory documents | class in `RFC-PROCESS.md` | extra requirement here |
|---|---|---|
| wrong line cite, typo, broken link | erratum | `tests/docs/test_claims.py` passes |
| new or reworded assumption row | documentation | the row states plain meaning, what breaks, how checked |
| new prohibition, narrower default, new DEFER case | tightening | the deviation row gets a basis (`derived` with cites, or `assumption`) |
| removed prohibition, wider default, removed DEFER case | loosening | same, plus rights-clarity non-regression (E39) argued in the proposal |
| add, change or withdraw a D-item or E-item | tightening or loosening, by direction | book cites for the book side of the row |
| anything in section 4 | rejected as an amendment; a fork with a new identity | n/a |

Any claim of enforcement added by a proposal must link the test, proof or CI job, or be
marked `planned (X)` with a workstream id (A-G) or open PR. `tests/docs/test_claims.py`
checks this mechanically.

## 4. The entrenched core

Statements the theory documents may not weaken (E42; book J3-01, J1-01, J7-12):

1. No person is owned, by a human or a machine.
2. Authority over a resource comes only from its owner, by explicit delegation that only
   narrows.
3. Every delegation is revocable by the delegator, and the revoke path cannot be blocked by
   the delegate or the operator (E41).
4. Constraints may only lower a verdict; only a grant may permit.
5. No mode, emergency or operator action relaxes enforcement (E41; part-4 L1862-1863).
6. Every effect is attributable to a signed principal chain and recorded before release.
7. The kernel never weighs rights against benefits (TD8) and never takes defensive or
   punitive action (E37).
8. A0 has no symbol in the kernel or the formal core (J2-39).

The machine side of this list (a pinned `#print axioms` inventory and an amendment gate in
CI) is planned (G). Until it lands, the list is enforced only by review.

## 5. What this RFC does not do

It does not change code or the engineering process. It does not let a vote decide a right
(part-8 L789-793). It does not make the theory true; it makes changes to the theory documents
visible, versioned, and checkable where a machine can check them.
