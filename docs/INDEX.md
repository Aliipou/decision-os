# Documentation index

The oracles keep their documents where they were, so every existing link and test
still works. This index groups them. Statements in oracle documents describe the
oracle at import time; where they disagree with the code, the code and tests win,
and `spec/KNOWN_GAPS.md` records the disagreement.

`SG` = `Aliipou/sluicegate@c731f31` (external; the in-repo copy was removed, D-10), `DM` = `../oracle/decision-os-min/`,
`CS` = `../oracle/contracts-spec/`.

## Normative (this repository)

- [Rewrite plan](../RUST_REWRITE.md) and [how work is run](../CLAUDE.md)
- [Project guide: rules, parts, benchmarks, state](PROJECT.md)
- [Known gaps](../spec/KNOWN_GAPS.md)
- [Branch and PR inventory, merge order](BRANCH_INVENTORY.md) (snapshot 2026-12-14)

## Rust implementation: audit log (`dos-audit`)

- Design: [design/audit.md](../design/audit.md). Status and open decisions: [status/audit.md](../status/audit.md). Red-team results: [findings/audit.md](../findings/audit.md).
- Code: [crates/dos-audit](../crates/dos-audit/) (sink, anchor, verifier, `dos-audit verify` CLI). Vectors: [conformance/vectors/audit](../conformance/vectors/audit/).

## Requirements and conformance

- [AE-1..AE-10 profile](../oracle/contracts-spec/conformance/PROFILE.md), [claim](../oracle/contracts-spec/conformance/CLAIM.md), [taxonomy](../oracle/contracts-spec/conformance/TAXONOMY_MAP.md)
- [Composition](../oracle/contracts-spec/COMPOSITION.md), [obligations](../oracle/contracts-spec/OBLIGATIONS.md), [containment](../oracle/contracts-spec/CONTAINMENT.md), [dependency rules](../oracle/contracts-spec/DEPENDENCY_RULES.md)

## Security model

- SG: [threat model](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/THREAT_MODEL.md), [threat and defense pairs](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/THREAT_DEFENSE_PAIRS.md), [assumptions](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/ASSUMPTIONS.md), [semantics](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/SEMANTICS.md), [TCB](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/TCB.md), [TCB discipline](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/TCB_DISCIPLINE.md), [key management](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/KEY_MANAGEMENT.md), [label propagation](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/LABEL_PROPAGATION.md), [security](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/SECURITY.md), [findings](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/FINDINGS.md)
- DM: [security](../oracle/decision-os-min/SECURITY.md), [docs folder](../oracle/decision-os-min/docs/)

## Formal

- This repository: [formal/audit/](../formal/audit/) (Lean 4 models of the audit chain and the verdict logic).
- SG: [formal/](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/formal/) (Lean 4, TLA+, Kani), [axiomatic foundation](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/AXIOMATIC_FOUNDATION.md)

## Decisions and positioning

- SG: [status](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/STATUS.md), [decisions](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/DECISIONS.md), [non-goals](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/NON_GOALS.md), [why not OPA](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/WHY_NOT_OPA.md), [why not DLP](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/WHY_NOT_DLP.md), [green team](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/GREEN_TEAM_authgate.md), [real agent test](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/REAL_AGENT_TEST.md), [MCP standardization](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/MCP_STANDARDIZATION.md), [positioning](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/POSITIONING.md), [prior art](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/PRIOR_ART.md), [first adopter](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/FIRST_ADOPTER.md)
- CS: [positioning](../oracle/contracts-spec/POSITIONING.md), [claim audit](../oracle/contracts-spec/CLAIM_AUDIT.md)

## Operations (oracle era; to be rewritten for the Rust service)

- SG: [deployment](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/DEPLOYMENT.md), [infra](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/INFRA.md), [disaster recovery](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/DISASTER_RECOVERY.md), [incident response](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/INCIDENT_RESPONSE.md), [migration](https://github.com/Aliipou/sluicegate/blob/c731f31e23a64363d2128b989d0422fdcf8a1797/MIGRATION.md)
- DM: [README](../oracle/decision-os-min/README.md), [infra](../oracle/decision-os-min/INFRA.md), [benchmarks](../oracle/decision-os-min/BENCHMARKS.md)

## History (not current status)

- SG: master plan, TODO, infrastructure plan, branches, industry and deployment readiness, feature freeze, changelog, comparative evaluation, team: all at the root of Aliipou/sluicegate@c731f31.
