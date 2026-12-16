# Policy brief: keeping AI agents inside the authority people give them

*Two pages, for readers without a technical background. Draft v0.1, 2026-12-15.*

## The problem

AI systems no longer only answer questions. As "agents" they use tools: they pay invoices,
send mail, change files, sign up for services. When an agent makes a mistake, is tricked by a
malicious web page, or is simply instructed badly, the damage lands on real people's money,
data and rights. Most safety work tries to make the AI itself behave better. That matters,
but it cannot be guaranteed: today's models can be persuaded, and they cannot be fully
inspected.

## The approach

Decision OS, with its kernel Sluicegate, takes a different and narrower route. It does not try
to make the agent good. It puts a gatekeeper between the agent and every action that affects
the world, and the gatekeeper follows a short set of rules that come from one idea: **people
own themselves and their property, and an agent may only act on what its owner has explicitly
handed to it.**

In practice:

- **Nothing without a grant.** The agent can do only what its owner delegated, and every
  hand-on of authority can only narrow it, never widen it.
- **Consent is tied to the exact action.** A "yes" for one payment cannot be reused for a
  different one.
- **Everything can be taken back.** Whoever delegated can revoke, and nobody else can block
  that.
- **When in doubt, a person decides.** Where the rules do not settle a question, the action
  waits for the people affected. Silence never counts as permission.
- **Everything is on the record.** Each action is logged before it happens, in a log that shows
  any later editing. Deleting the newest entries shows only against a separate checkpoint of the
  log's end; today that checkpoint is kept next to the log, so someone who can rewrite both is
  not detected until it moves to a separate host (planned (PR #12)).
- **The model never approves itself.** The AI may suggest; it can never grant permission.

## What has been checked

The rules for delegation, combining decisions, one-time use of approvals and the tamper-evident
log are written as mathematical models and checked by a proof assistant (Lean), with bounded
automatic checks of the actual code and several hundred tests, including tests written by
independent reviewers trying to break it. These checks run automatically on every change. They
show that the *models* are consistent and that the code passes the tests; they do not prove
that the software has no bugs. Details and links: the project's axiom table and evidence list.

One limit must be stated: in the current release, the product's command-line tool uses the
gatekeeper's policy and audit log, but the delegation and enforcement parts (checked as models and by tests) are
not yet connected to it. Connecting them is the next step of the project.

## What it cannot do

Policy makers should not over-read this kind of tool. It **cannot**:

- tell whether a person who approved something was pressured, confused or deceived;
- tell whether a deal is fair, or whether a supplier secretly belongs to an insider, unless an
  accountable person states the facts;
- stop agents of different owners from colluding as long as each stays within its own
  permissions;
- confirm that the key-holder is a human acting freely;
- decide disputes. It stops and hands them to people; the quality of the outcome depends on
  those people and institutions.

## The values behind it, and their limits

The rules come from a book that grounds individual liberty in religious axioms. The software
uses none of the religious content: no rule and no proof refers to it. The same core rules
(no one is owned; authority comes only from the owner; every delegation is revocable; every
action is attributable) can be accepted on religious grounds, on the natural-rights tradition
of Locke, or as what free parties would agree to. Where the project departs from the book, it
says so and why, and every premise it cannot check is listed with what would break if it were
false.

## Recommendations

1. **Regulate effects, not just models.** Require that AI agents act through an auditable
   gate that ties every consequential action to a named human authority and an exact consent.
2. **Make revocation a right.** Any delegation to an AI agent should be revocable at once by
   the person who gave it, with no path for the agent or the provider to block it.
3. **Forbid *silence means yes*.** Unanswered requests for approval should lapse, not proceed.
4. **Ask for an assumptions register.** Vendors claiming safety should publish what their
   safety claims depend on and what they cannot detect, not only what they prevent.
5. **Say "contained" rather than "aligned" in claims.** A system can demonstrate that an agent stayed
   within granted authority; no one can currently demonstrate that an agent's values are
   right.

*Contact and evidence: project repository, `docs/README-draft.md`.*
