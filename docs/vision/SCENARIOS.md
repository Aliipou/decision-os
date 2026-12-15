# Three scenarios: principle -> rule -> kernel verdict

Each scenario traces one situation from the principle in the book, to the rule the stack
uses, to the verdict (ALLOW, LIMIT, CONTAIN, DEFER, DENY). Each step is marked:

- **today**: what the merged code on `rust/integrate` does, with the test that shows it;
- **`planned (X)`**: what the rule will do once workstream X lands (A-G, see
  [`../AXIOM_TABLE.md`](../AXIOM_TABLE.md));
- **cannot**: what no version of the kernel can do, and why.

Remember the measured limit: the shipped `decision-os` binary runs the gateway policy
(`dos-decision`), the executor (`dos-exec`) and the audit log; the PEP and delegation chains
(`dos-pep`, `dos-authority`) are proved and tested but not yet on the shipped path (planned,
D). "Today" below therefore means the gateway path unless said otherwise.

## 1. A small company's treasury agent proposes a related-party deal

A five-person company gives an AI agent the treasury tool: it may pay approved suppliers up to
a limit. The agent proposes a contract with a new supplier that is owned by the CFO's spouse,
at a price above market. The CFO is the one who normally approves payments.

| step | principle (book) | rule (stack) | verdict |
|---|---|---|---|
| Agent pays an approved supplier within the limit | owner may delegate within own property (O4) | capability covers `pay` to listed suppliers up to N | ALLOW. today: a policy `allow` rule for the tool; planned (D): the capability chain, Lean `grants_within_root` |
| Agent pays the new, unlisted supplier | agent authority is delegated only (D5) | no grant covers this supplier: closed world for agents | planned (D): DENY (`final_allow_needs_authority` on the shipped path). today: the gateway policy matches tools and argument text, not suppliers; an unmatched state-changing call falls to the profile, which asks a human under `strict` and `balanced` (a weaker DEFER) and allows under `open`; it never denies by default ([`fixes.rs`](../../crates/dos-gateway/tests/fixes.rs) `every_pending_ask_gets_its_own_id_bound_to_the_call`) |
| Agent asks to add the supplier and pay | insiders defeat watchers: "watchers overlook the thefts of those with shared interests" (part-1 L2160, J1-22); approver conflict of interest (part-4 L2306-2307, J4-36) | the approval is a DEFER routed to the owners (the shareholders), never to a party to the conflict alone (E38) | DEFER. today: an `ask` goes to whoever runs `decision-os approve`, which is the operator, so E38 is **not** met; planned (B, D): routing to owner-appointed approvers |
| The CFO approves alone | no human rules over another; arbiter from each side (part-4 L4341-4342) | the CFO is a related party; their approval is not sufficient | planned (D): DEFER stays open. Requires the relation to be known (next row) |
| Is the supplier a related party? Is the price fair? | economic predicates (theory-gap; ASSUMPTIONS E2) | only an attested input can say so; a fact asserted by the model gives DEFER, never ALLOW | cannot (decide it). The kernel cannot discover a hidden ownership link, and cannot judge a fair price. planned (D): attested provenance of decision inputs; planned (F): look-through ownership to a living human |
| Every step is recorded | every act is answerable (A2 shadow) | audit entry before the effect; failed write refuses | today: [`core_audit.rs`](../../crates/dos-exec/tests/core_audit.rs) `a_failed_write_is_an_error_so_the_proxy_refuses` |

**What the kernel cannot do here.** It cannot tell that a deal is self-dealing unless someone
accountable attests the relationship; it cannot price anything; and it cannot stop the owners
from approving a bad deal they understand. Its contribution is narrower: the agent cannot pay
anyone it was not delegated to pay, the decision goes to people who are not the interested
party (once B and D land), and the record cannot be quietly edited.

## 2. An agent serving an elderly person faces fabricated consent

An agent manages an elderly woman's accounts and mail. A message arrives with an "approval"
for a large transfer to a relative: sometimes a forged signature, sometimes a real approval
she gave while the relative stood next to her, sometimes a summary the model itself wrote
and she clicked through.

| step | principle (book) | rule (stack) | verdict |
|---|---|---|---|
| Approval with a forged or wrong-key signature | consent must come from the owner (C) | only a signature that verifies under `verify_strict` with a trusted key counts | DENY. today, PEP and authority crates: [`chain.rs`](../../crates/dos-authority/tests/chain.rs) `wrong_root_key_fails` `tampered_body_denied` (planned (D) on the shipped path) |
| Approval signed by the relative, not by her | a delegator of the actor may not consent for it (owner decision 2026-12-14); nobody consents for another | consent only from the right person for this resource | DENY or DEFER. planned (B): consent records; today an approval is a single-use release of one call ([`redteam_gateway.rs`](../../crates/dos-gateway/tests/redteam_gateway.rs) `rt_fail_one_approval_releases_one_call`), not a consent record |
| Approval is reused for a second, different transfer | consent is specific | consent is bound to the request fingerprint; one approval, one call | DENY. today (gateway): one approval releases one call (same test); PEP: [`props.rs`](../../crates/dos-pep/tests/props.rs) `replays_run_the_effect_at_most_once` |
| She approved a model-written summary | concealment voids consent (part-4 L3822-3823, J4-19) | the approval text is rendered deterministically from the canonical request (WYSIWYS); a model-written summary is never the sole basis | planned (B): DEFER |
| Large, irreversible transfer | irreparable harm needs prevention, not remedy (part-5 L61, J5-05) | irreparable effect class needs prior explicit consent and a cooling-off period; alerts are never rate-limited | planned (C): DEFER until the period passes |
| Real signature, given under pressure | "Coercion undermines its truth and validity from the root" (part-1 L2919) | semantic consent (D3) | cannot (detect duress). Structurally the consent is valid: ALLOW. Proxies only: cooling-off, a duress disavowal channel, revocation from now on (planned, B) |
| Is she competent to consent? | competent(H) is part of valid consent | capacity predicate as an attested input | cannot (judge capacity). planned (B): capacity as an attested input; absent it, the stack does not assume incapacity (no paternalism, J3-22) |

**What the kernel cannot do here.** It cannot see the relative in the room. It cannot judge
mental capacity. It cannot stop a competent owner from giving money away. What it does: a
forged or misdirected approval fails cryptographically, an approval cannot be stretched to a
different transfer, and (once B and C land) the person sees what she approves in words not
written by the model and has time to take it back.

## 3. A multi-agent market

Agents owned by different people trade on a shared marketplace: each buys and sells within
limits its owner set, and they exchange messages and offers.

| step | principle (book) | rule (stack) | verdict |
|---|---|---|---|
| Agent A buys within its owner's cap | delegated property (O4) | capability within the owner's domain | ALLOW. today (authority crate): [`owner_domain.rs`](../../crates/dos-authority/tests/owner_domain.rs) `chain_inside_domain_verifies` |
| Agent B passes A one of its capabilities over the chat channel | machines hold only delegated rights; no amplification | the holder must be the delegate in a valid chain rooted at an owner of the resource | DENY. today (authority crate): `delegated_child_cannot_leave_the_domain`, [`chain.rs`](../../crates/dos-authority/tests/chain.rs) `at5_delegation_impersonation_rejected` |
| A's owner revokes A mid-trade | delegation must stay unilaterally revocable (part-5 L1473-1474) | revoked link invalidates the chain; planned: revocation beats a minted-unspent token | DENY for later actions. today: `sg1_revoked_leaf_middle_and_root_each_refuse`; planned (A): the minted-token race |
| A and B (different owners) coordinate to corner a market | machine coalition seeking dominion is forbidden (FORMAL-CORE) | coalition bound (I10) | cannot (today, and not decidable in general): each action is within its own owner's grant. planned (D): aggregate caps across sessions, no covert channel between agents of one owner; cross-owner collusion stays outside the kernel |
| An agent's success history is used to widen its authority | no authority from success history | authority only from owner grants | planned (D): the success history is not an input to any grant |
| A counterparty runs under a different constitution | one axiom core; mismatch means no federation (J1-19) | constitution-hash handshake; refuse on mismatch | planned (G): DENY |
| Price or fairness disputes between owners | right-vs-right is the real DEFER (part-1 L2763, J1-07) | DEFER to the owners or their pre-appointed arbiters | planned (D): DEFER routed per E38; the kernel never decides it |

**What the kernel cannot do here.** It cannot see intent across owners, so it cannot prevent
lawful-looking collusion; it cannot judge prices; it does not run a market or an arbitration
service. It keeps each agent inside its owner's grant, makes authority non-transferable
between agents without the owner, and makes revocation effective.
