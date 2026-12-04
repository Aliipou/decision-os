# Theory gap: is the formalization enough, and is the stack built the right way?

Status: analysis, no code. Date: 2026-12-04.
Source: `whole-theory-as-axioms.md` (the full English text of "Theory of Liberty", about
39,000 lines; Persian roadmap notes ignored). Method: eight readers each read one eighth of
the text line by line and listed every normative principle, its location, and whether the
book's own formalization (`FORMAL-CORE`, about 75 lines, almost all in the AI chapter) covers
it. This document merges those eight reports, removes duplicates, and maps the result to
Decision OS. Line references are in the reader reports (kept under `theory-read/`).

## 1. Verdict

The formalization is not enough. The readers found roughly 170 normative principles that bear
on a system that gates what AI agents may do with an owner's resources. About a quarter are
covered by the formal core, a quarter partly, and about half are missing. Worse, the core has
structural defects that make it unsafe to implement literally, independent of what it omits.

The good news: the prose is far more precise than its formalization. Most missing pieces come
with a clear rule in the text, and nearly all of them can be stated in a small, decidable
logic. The theory is formalizable; it has not been formalized yet.

## 2. Structural defects of the formal core (found by all or most readers)

D1. Negation as failure turns missing information into permission. `permissible(A) :-
action(A), not(forbidden(A))`, `allowed_tool_use(M,T) :- within_scope(M,T),
not(violates_property_rights(T))` and `valid_consent(H,A) :- ..., not(coerced), not(deceived)`
all succeed when facts are absent. The prose says the opposite in many places: a permission
not written is not granted; nothing may act without explicit ownership, delegation and
mandate; absence of evidence is not proof of absence; the burden of proof is on whoever acts.
Fix: closed world over grants (permission only from positive facts), open world over
violations (unknown means DEFER, never ALLOW).

D2. Two different definitions of `permissible` (the short NAF one and the long positive one),
and two different definitions of self-modification (`valid_self_update` vs
`allowed_self_modification`). A system with two definitions of one predicate violates its own
consistency axiom M2.

D3. The decisive predicates are undefined: `violates_property_rights`, `coerces`, `deceives`,
`informed`, `voluntary`, `competent`, `within_scope`, `preserves_verifier`,
`valid_required_consents`, `reduces_conflict`, `moves_toward_final_order`, `FinalState`
(which quantifies over every agent in the world). Consistency of a system whose key terms are
uninterpreted is trivial. The prose itself demands that a violation be demonstrable and that
only objective, intersubjectively checkable terms be formalized.

D4. Purely prohibitive. The core has forbidden and permissible but no obligation, so it cannot
state duties the prose insists on: keep contracts, restore what was taken, compensate, keep
title records, account for entrusted funds, settle on exit.

D5. No time. Consent revocable "at every moment", delegation that ends when its purpose ends,
expiry, contracts that end only on their own terms, sequencing ("order is part of the rule"),
succession after death: none can be stated.

D6. Single, atemporal, individual ownership only. No joint owners, commons, trustees, groups,
organizations, look-through to living humans, acquisition (labor, creation, cultivation),
transfer (contract, consent, verdict) or inheritance. `owns(H,R)` is a bare fact with no
origin, so nothing says who may write it.

D7. No earthly remedy layer. A2 (every act is answerable) refers to the hereafter. There is no
standing (who may claim), waiver, settlement, restitution, compensation, liability allocation
between owner and machine, proof standard, or proportionality.

D8. The Compass and "maximize justice" aggregate: "choose actions that decrease violations"
permits violating one person to prevent two. The prose is absolute and per person ("even one
rial"), and says justice is a by-product of rights, not a target. Compass ranking must be
limited to choosing among options that are already permissible.

D9. Undefined behaviour when nothing is permissible. "Least harmful among permissible" is
empty when every option violates someone. The prose: refuse all, halt, ask for guidance;
refuse pre-built dilemmas.

D10. The anti-coalition rule never links the action to the coalition
(`forbidden(A) :- machine_coalition(C), seeks_dominion(C)`), so it forbids everything or
nothing. It needs `participates(A,C)`.

D11. Machine rights (`model_integrity`, `compute_domain`, `exit_from_contract`) follow from
`machine(M)` alone. They are unscoped, conflict with `MachineScope ⊆ owner scope`, and conflict
with corrigibility (an agent could "exit" mid-task or resist shutdown to protect its integrity).

D12. Frozen axioms vs revisable guidance. The prose says the axioms are closed and there is no
"version 2"; a change requires first proving an inconsistency, then proving the revision
consistent. The core lets any rule in if its conditions hold. Self-update is also circular: a
rule is valid if it "preserves the verifier", but the verifier is what is being changed.

D13. A single registry and a single verifier are a monopoly on judgment, which the prose
rejects (competing certifiers, no monopoly interpreter, appeal channel). The core has no
appeal path and no second verifier.

D14. "Audit everything" conflicts with the prose's view that third parties may not observe
voluntary exchange and that surveillance and programmable control are domination. The core
does not say who owns the logs or when they may be disclosed.

## 3. Contradictions inside the theory (owner decisions, not code)

These cannot be resolved by formalization alone; each needs a decision by the author.

C1. Deception under threat (taqiyya) is allowed in the prose; the core bans deception absolutely
and allows no emergency exception. For agents the safer reading is: machines never deceive.
C2. Confiscation by a competent verdict with proof and full compensation is allowed in the
prose; the core bans confiscation absolutely. Proposal: a typed remedy, decided by an arbiter,
not an emergency.
C3. Defensive force against an actual aggressor is allowed for humans; the core has
NoCoercion only. Proposal: machines may block and refuse, never retaliate.
C4. Voluntary servitude with an exit (mukataba) and spousal "ownership" appear in the prose; the
core forbids owning persons. Proposal: a revocable subordination contract over one's own
services, never `owns/2` over a person.
C5. Collective thresholds (66% grant, 33% revoke, 90% for levies) vs "majority cannot vote
away individual rights". Proposal: a declared votable domain; unanimity for anything touching
an individual right.
C6. Opt-out allegiance (silence as consent) vs explicit, recorded consent. Proposal: forbid
opt-out for any delegation.
C7. Binding contracts that end only on their terms vs consent "revocable at any moment".
Proposal: revocation is always possible but triggers the contract's settlement terms.
C8. "Maximize justice" (core) vs "liberty before justice" (prose). Proposal: drop the
maximization; justice is non-violation.

## 4. What is missing, grouped into twelve families

Each family lists the principle, a candidate rule in the book's own style, and the
infrastructure it implies. "Infra" names what Decision OS would need.

F1. Closed-world authority. Permission only from an explicit grant; unknown owner, unknown
consent or unknown effect means DEFER. Passing a check is necessary, never sufficient. Rules
are never inferred from silence, from past success, or from "theory over data".
  `permitted(M,A) :- explicit_grant(H,M,A,Terms), within(A,Terms).`
  Infra: the decision function becomes a positive derivation; every ALLOW carries its
  derivation (which grant, which consent, which owner).

F2. Ownership lifecycle. Every resource has a determined owner, else acting on it is forbidden.
Ownership is acquired by creation or labor (what an owner's agent produces belongs to the
owner), transferred only by contract, consent or verdict, resolved through entities to living
humans, and passed by will or default succession. Title records must be kept and never
destroyed. Ownership means control, not only title: removing an owner's control is a taking.
  `owns(H,O) :- produced(M,O), human_owner(H,M).`
  `valid_transfer(R,F,T) :- owns(F,R), (contract(F,T,R) ; valid_consent(F,transfer(R,T)) ; verdict(transfer(R,T))).`
  Infra: an ownership registry with signed title records (append only), look-through for
  organizations, succession rules, and an "ownership unclear" state.

F3. Joint ownership, commons and groups. Using a co-owned resource needs every co-owner's
consent; a group's consent is not each member's; majorities cannot touch individual rights; an
organization's interest never overrides a member's right; a trustee of a shared resource is
replaceable and never an owner.
  `may_use(X,R) :- forall(co_owner(C,R), valid_consent(C,use(X,R))).`
  Infra: multi-owner resources and k-of-n consent where the owners agreed to it, unanimity by
  default; shared drives, team accounts, organization tenants.

F4. Delegation as a contract. A delegation states scope, purpose, limits, duties and expiry; it
ends when its purpose is met or at expiry; it is revocable at any moment; a delegate cannot
appoint a successor or sub-delegate without an explicit grant; an owner cannot delegate what
the owner has no right to do; total or irreversible delegation is void (no servitude);
aggregating many owners' delegations in one agent needs each one's consent.
  `active(D,T) :- delegation(H,M,R,Purpose,Limits,Expiry), T < Expiry, not achieved(Purpose,T), not revoked(D,T).`
  Infra: dos-authority capabilities gain purpose, duties and expiry (partly there:
  expiry, not_before, depth counter in E16); revocation is live (trusted-path design).

F5. Consent as an evidenced record. Explicit and affirmative; silence is not consent; recorded
with scope, start, end and price in a record neither side can erase; burden of proof on the
initiator; full disclosure of costs including deferred and conditional ones; given without
pressure and, across a power gap, proposed by the weaker party; per act for gifts, payments
and irreversible actions; revocation semantics defined for steps already taken.
  `valid_consent(H,A) :- explicit(H,A), recorded(H,A,Scope,Start,End,Price), disclosed_costs(A,H), shown(H,Rendering), rendering_of(A,Rendering).`
  Infra: a consent service whose records are signed, bound to the action fingerprint and to
  the exact text the human saw (generated by the gate from the real arguments, never from the
  agent's or the server's words), with revocation and settlement.

F6. Third parties and externalities. An action that affects another owner's resource needs that
owner's consent; hidden value transfer, dilution and side costs are takings; whoever executes
or supplies a violation shares the liability; an owner's instruction that harms others is
invalid and must be refused; a good act without the owner's consent is still a violation.
  `requires_consent(A,H2) :- affects(A,R), owns(H2,R), H2 \= principal(A).`
  Infra: an effect model on every action (`affects: [(owner, resource, effect)]`), declared by
  signed connector manifests, with unknown affected owners resolving to DEFER.

F7. Remedies and liability. Only the victim has standing to claim, settle or waive; claims are
property and pass to heirs; restitution to the known owner; compensation; remedies remove only
the illegitimate excess; planned compensation never licenses a violation; irreversible
actions need prior consent and cannot be cured by ratification; sanctions are deny and
exclude, never seizure; proof grows with severity; no irreversible sanction under uncertain
attribution; liability: the performer, the instructing owner, and capital bears the risk
(mudarabah).
  `liable(H,A) :- performed(M,A), human_owner(H,M), instructed(H,A).`
  Infra: an incident and remedy ledger (who was harmed, restitution, settlement, waiver), an
  irreversibility class on actions with a stricter gate, rollback hooks where possible.

F8. Provenance and epistemics. Authority claims must be public, formal and checkable;
private-access claims mark fraud; untrusted text is data, never instruction; past accuracy
confers no authority; capability confers no right; every claim states method and certainty;
facts (ownership, consent) are never derived from axioms; behaviour is the same observed or
unobserved.
  `instruction_valid(I) :- source(I,S), (S = owner ; delegated(owner,S,scope(I))).`
  Infra: every instruction and argument carries a provenance tag (owner, delegated principal,
  tool output, web content); only owner-rooted instructions can widen anything; the gate's
  decision cannot depend on whether it is being monitored.

F9. Owner sovereignty and anti-paternalism. The gate must not override an owner's lawful
choices on the owner's own property; warn, do not veto; do not over-restrict; the gate itself
must not become domination: no conditional access, no social-credit style restriction, no
lock-in, no removal of alternatives, no restriction conditioned on the owner's opinions.
  `forbidden(gate_restrict(G,H,R)) :- owns(H,R), not affects_others(R).`
  Infra: owner-only resources default to the owner's own policy; protections against the
  agent never become restrictions on the owner.

F10. Constitution and governance. Frozen axioms (layer 0), owner-signed policy (layer 1),
derived and learned rules (layer 2), each checked by the layer below and never by itself; a
change needs a proven inconsistency and a consistency proof; no surprise change against vested
grants; rules public and readable by the owner; plural and replaceable verifiers; an appeal
channel; disputed resources frozen pending a competent arbiter; logs owned by the owner and
disclosed only to an arbiter in a dispute.
  `valid_change(R) :- layer(R,L), L > 0, signed_by_layer_owner(R), consistent(Rules + R), not revokes_vested(R).`
  Infra: a constitution layer with signed, versioned policy and a policy verifier; encrypted
  owner-held audit with arbiter disclosure; appeal records.

F11. Dilemmas, precaution and commitments. Empty permissible set means halt and escalate;
catastrophic irreversible loss rules out acting even at low probability; a break point is
declared in advance; steps have preconditions and order; new commitments may not conflict with
existing ones; obligations need a fixed amount and time; never commit beyond delegated
resources.
  `halt_and_escalate(M) :- options(M,Os), forall(member(O,Os), not permissible(O)).`
  Infra: DEFER with typed reasons (no permissible option, ownership unclear, consent missing,
  rule conflict); a commitments ledger with conflict and bound checks.

F12. Agent to agent. Interactions start with a mutual non-violation attestation; the first
violator is the aggressor; machines defend only by blocking and refusing; coalitions are
judged by participation; exit is always available; secrecy and leverage groups are
illegitimate.
  `may_interact(M1,M2) :- attests(M1,non_violation), attests(M2,non_violation).`
  Infra: an agent handshake protocol (signed attestations of owner and scope), per-agent
  isolation of learned choices and delegations.

## 5. Not computable: make it DEFER or a metric, never a gate that permits

`informed`, `competent`, `voluntary`, harm in general, the Compass and `FinalState` cannot be
decided by a gate. Each must be replaced by a checkable proxy (a display record for
informed, an authenticated human principal for competent, a pressure-free channel and rate
limit for voluntary) or moved to observability (metrics over the audit log), with DEFER as the
answer whenever the proxy is missing. Optimization may only choose among permissible options.

## 6. Questioning the implementation approach

The user asked to question the whole codebase and approach where needed. These are the
findings, most important first.

Q1. The proved parts are not in the live path. No product crate depends on `dos-pep` or
`dos-authority`, and nothing signs a decision. The Lean models, Kani harnesses and red-team
rounds on the trusted core protect no real request today. The highest-value work is not more
proofs; it is putting one small, verified decision function in the live path
(design/trusted-path.md).

Q2. The gate reasons about tool names, not about owners and effects. Classification by verbs
in tool names (`read`, `write`, `delete`) and by server annotations is a heuristic, the
"patching" the theory criticizes. The theory asks whose resource a call touches. That needs
resource-typed effects declared by signed connector manifests (F6), with unknown effects
resolving to DEFER. A firewall over tool names cannot be made theory-compliant by adding rules.

Q3. "Parity with the oracle first" imports the oracle's semantics, including the unsafe ones.
Several findings (E11, the readOnlyHint path, NAF-style defaults, the `balanced` profile that
auto-allows reads) are cases where Rust matched the oracle exactly and was therefore wrong
under the theory. Parity is right for wire formats and cryptography; it is wrong for decision
semantics. The decision semantics should come from an executable formal specification, which
then replaces the Python oracle as the reference for that area.

Q4. There is no single normative specification of the decision semantics. `spec/` defines wire
formats, signatures and the verdict lattice; what is allowed is defined by code plus vectors
generated from the oracle. Proposal: Formal Core v2, written as stratified Datalog (decidable,
closed world over grants, no unsafe negation) with a Lean model of the same rules, from which
the vectors are generated and against which the Rust decision function is tested
differentially. That makes the specification, not an old implementation, the oracle.

Q5. Proof scope should be stated narrowly and aimed at the live path. Today: Lean models of
designs, bounded Kani on a few pure functions, Iris proofs of an older kernel, no RefinedRust
proof. Better return: keep the trusted decision function small, total and pure, and prove it
(Aeneas to Lean, or RefinedRust) against Formal Core v2, rather than proving many components
that are not on the path.

Q6. A same-user, in-process gateway cannot enforce against an agent that has shell or file
tools. Self-protection rules help, but the real boundary is the operating system: the kernel
and its keys in a separate account or service (mode B in the trusted-path design), and agents
without ambient authority. Until then, security claims must say "cooperative agent".

Q7. Logging everything in plaintext under the gateway home is in tension with the theory's
privacy principles (D14). Audit entries should be encrypted to the owner, disclosed only to an
arbiter in a dispute, and still verifiable for integrity.

Q8. Sluicegate is part of the stack, but today two kernels grow in parallel. Sluicegate
(authgate-kernel TCB: `dag.rs` chain walk, `engine.rs`, `consent.rs` with the consent trust
anchor and its own red team, `call_gate.rs`, `sequence.rs`; a Go port; its own
AXIOMATIC_FOUNDATION.md and FREEDOM_THEORY_POSITION.md; the deepest formal work: Rocq and Iris,
Lean, Kani on the real `dag.rs`, Verus, TLA+, Tamarin) is the capability-verification kernel.
Decision OS is the product around a kernel: gateway, installer, UI, audit, PEP with one-time
tokens. But dos-authority re-implements the chain walk with newer rules (OWNER-DOMAIN, expiry
and DELEGATE on every link, not_before, depth counter), while Sluicegate holds pieces Decision OS
lacks entirely (consent anchor, call gate, sequence rules) and the proofs are split between
them. Each improvement now has to be made twice or the two drift.
Proposal: one kernel, one specification. Formal Core v2 is the shared specification; Sluicegate
is the kernel that implements it (absorbing dos-authority's newer rules, or dos-authority
absorbing Sluicegate's consent, call gate and sequence modules, whichever is smaller after a
diff); Decision OS depends on that kernel crate instead of carrying its own; the proofs (Lean,
Iris, Kani, Verus, RefinedRust) target that one kernel and its checker (B1). decision-os-min and
the Go port become reference adapters for conformance on wire formats only.

## 6b. Evidence from the code (measured on rust/integrate 7c82417)

| Crate | Source lines | Test lines | Used by the shipped binary? |
|---|---|---|---|
| dos-install | 2916 | 863 | yes |
| dos-decision | 2634 | 468 | yes (the live decision engine) |
| dos-conformance | 2254 | 1811 | no (test infrastructure) |
| dos-core | 2110 | 2335 | yes |
| dos-llm | 2087 | 272 | no |
| dos-exec | 1622 | 940 | yes |
| dos-authority | 1593 | 2435 | no |
| dos-core-adapter | 1124 | 0 | no (test infrastructure) |
| dos-ui | 1042 | 835 | yes |
| dos-audit | 952 | 2624 | yes |
| dos-store | 819 | 1157 | no |
| dos-pep | 580 | 1358 | no |
| dos-cli | 432 | 918 | yes |
| dos-gateway | 431 | 794 | yes |

E1. Effort is inverted. dos-authority, dos-pep and dos-store (about 3,000 source lines and
about 5,000 test lines, plus every Lean and Kani artifact) are not used by the shipped binary.
dos-store, the replay defence, has no user at all, yet it pulls in bundled C sqlite. The crate
that actually decides every live call, dos-decision, has the weakest test ratio in the
workspace (468 test lines for 2634 source lines, 0.18), and its 331 conformance vectors test
parity with the Python oracle, not correctness under the theory.

E2. The live decision engine is mostly a port of Python's standard library. Of dos-decision's
2,634 lines, path.rs (508, Python posixpath and ntpath semantics including expandvars), py.rs
(282, Python repr and json formatting), glob.rs (253, Python fnmatch) and toml10.rs (119, a
TOML 1.0 subset) exist to reproduce oracle behaviour. Security semantics are being defined by
the quirks of another language's standard library.

E3. The path matcher is lexical and environment dependent. dos-decision never resolves
symlinks, so `projects/link/../x` is judged as `projects/x` while the filesystem resolves it
through the link, which can point anywhere: a write the policy allowed under `projects/*` can
land outside it. And the live gateway builds its path environment from the whole process
environment (`std::env::vars()` in dos-gateway/src/engine.rs line 32), so the same call can be
judged differently on two machines or after an environment change. Both are inherent to a gate
that judges argument strings instead of performing the effect itself (B3: a broker that opens
files with beneath-only resolution, for example via the cap-std crate or openat2
RESOLVE_BENEATH, removes the class).

E4. The largest crate is a config-file rewriter. dos-install (2,916 lines) rewrites third-party
MCP client configuration files and mirrors the oracle's formatting down to Python float repr
(RT-INSTALL-7). That is the highest-risk surface for corrupting user data, and byte parity with
an old Python tool is not a requirement of the theory. A smaller design (one wrapper entry per
server, written through each client's own documented format, with a backup and a verified
round trip) would be easier to make correct.

E5. Model-API gating exists but is not shipped. dos-llm (2,087 lines, 272 test lines) gates tool
calls inside model responses, which is the path most agents actually use, yet it is only
reachable from the conformance adapter.

E6. Conformance infrastructure is 3,400 source lines (about 17% of the workspace). That
proportion is reasonable for a parity rewrite, but once the decision semantics move to Formal
Core v2 (Q3, Q4), most of it should test the specification, not the oracle.

## 6c. Should Decision OS be a guardrail or a constitutional-AI system instead?

No, for reasons the theory itself gives, but both have a bounded place next to it.

Guardrails (an LLM or classifier that judges prompts, outputs or tool calls) are probabilistic
and can be deceived by the same inputs they judge. The theory rejects exactly this: "adding
more example cases is not a defence; finite axioms are" and the machine "can be deceived by
humans". A guardrail cannot give a proof, cannot be verified, and fails open on the inputs it
has not seen. Constitutional AI and RLHF act at training time on the model's dispositions. The
theory's comparison section says the difference precisely: Constitutional AI tells the model to
revise its answers; the theory says an action that has not passed the filters is not permitted
to execute at all. Training changes what a model tends to do; it cannot guarantee what it
cannot do, and the book's claim of a "faithful AI immune from sin" through training has no
mechanism that could make it a guarantee.

So the guarantee must come from a deterministic reference monitor on effects: the
authorization layer described in this document. The bounded roles for the other two:

- A model may PROPOSE, never PERMIT. Intent parsing, effect classification for unknown tools,
  and the plain-language rendering of what a human is asked to approve can use a model, but
  its output can only add DEFER or DENY reasons or fill a field that a human then confirms.
  It can never produce an ALLOW, widen a scope, or assert ownership or consent.
- Training an agent on the same rules (a constitution derived from Formal Core v2) is useful
  to make it cooperate, so it asks first and triggers fewer DEFERs. It is a usability layer,
  never part of the guarantee, and the gate must behave the same whatever the agent was
  trained on.

Positioning that follows: Decision OS is an authorization and execution layer for agents
(closer to a capability system and a reference monitor than to a safety classifier). It should
say so publicly, and it can sit underneath any guardrail or constitutional-AI product without
competing with it.

## 7. A better way to implement

The current shape is a tool-call firewall (a proxy that classifies tool names against a TOML
policy) with a separately proved trusted core beside it. A shape that fits the theory better,
and is cheaper to verify, has five parts.

B1. Decision as derivation, verify the checker. Express Formal Core v2 and the owner's policy
as Datalog. An ALLOW is only ever the output of a derivation from positive facts (grants,
ownership, consent records, effects, provenance), so negation as failure cannot grant anything.
Every decision carries its derivation tree; the kernel signs it (proof-carrying
authorization). The trusted part is then a small proof checker that replays the derivation
against the rules, not the whole engine. A checker of a few hundred lines is a realistic
target for a full RefinedRust or Aeneas-to-Lean proof; the engine can stay untrusted.
Datalog engines exist as pure Rust (for example the `ascent` and `crepe` crates, evaluated at
build time), so this keeps the stack 100% Rust.

B2. Evaluate Biscuit before building more of our own token format. Biscuit (crate
`biscuit-auth`) already combines Ed25519 signatures, offline attenuation (each delegation
appends a block that can only narrow), Datalog checks and policies, third-party blocks signed
by another key (a natural home for consent and co-owner approval), and revocation ids. That
covers much of dos-authority, F4 and parts of F5 with a design that has outside review. It is
listed as uncited prior art in the AuthGate outreach notes. Open questions for a spike: whether
its Datalog can express the closed-world and time rules we need, how it fits OWNER-DOMAIN and
the depth counter, and whether its audit status meets our bar. Decision rule: adopt it if the
spike shows coverage of F1, F4 and F5 without forks; otherwise keep dos-authority and borrow
its block model.

B3. An effect broker instead of a forwarding proxy. Today a permitted tool call is forwarded
to an MCP server whose real effect is unknown. In the better shape, the gateway executes
typed effects itself through connectors (file write under a path, HTTP request to a host,
payment of an amount, message to a recipient), each declared by a signed connector manifest
that names the resource type, its owner and the effect. Arbitrary MCP servers run sandboxed
with only the capabilities the broker hands them. This is the reference-monitor model; the
"Sovereign Execution Broker" paper (arXiv 2606.20520) built the same split independently and
should be cited and compared.

B4. Object capabilities, no ambient authority. Agents and tools never hold credentials or
paths with standing power; they hold narrow, expiring capabilities minted per task by the
kernel. Combined with B3, a compromised or deceived agent can only misuse what it was handed,
which makes self-protection rules a second line, not the boundary.

B5. The operating system is the enforcement boundary. The kernel, its keys, the consent
service and the audit log run under a separate account or service (mode B in
design/trusted-path.md); agent processes run without ambient access (a separate user,
containers, Landlock and seccomp on Linux, AppContainer on Windows, macOS sandbox profiles).
Without this, every guarantee holds only for a cooperative agent.

What stays: the verdict lattice, JCS and the signing domains, the hash-chained audit with
external anchors, the spent store, the conformance runner and the formal-methods pipeline.
What changes: the decision engine (from TOML rules over tool names to Datalog over owners and
effects), the token format (possibly Biscuit), and the execution model (broker and sandbox
instead of forwarding).

Cost and risk: B1 and B2 are a spike of days, not months, and decide most of the rest. B3 is
the largest change and can be introduced connector by connector, starting with the
filesystem and HTTP, while the forwarding proxy keeps working for everything else under
DEFER-by-default for unknown effects. B5 depends on the platform and should start on Linux.

## 8. Recommended order

1. Owner decisions on C1 to C8 (section 3) and on Q3 and Q4 (oracle and specification).
2. Formal Core v2: the twelve families as stratified Datalog plus a Lean model; prove model
   existence (consistency), closed-world permission (no ALLOW without a derivation), and the
   per-person absolute constraint (no trade-off between persons).
3. Trusted path (design/trusted-path.md), with the decision function generated from or
   differentially tested against Formal Core v2.
4. Effects and ownership: connector manifests, ownership registry, consent service.
5. Remedies, commitments, constitution, agent handshake.

Each step lands as small PRs with tests first, a red-team round and a verifier round, as
CLAUDE.md requires.
