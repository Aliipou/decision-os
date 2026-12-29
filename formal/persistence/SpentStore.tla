------------------------------ MODULE SpentStore ------------------------------
(*
  One-time spend through the PEP and the durable spent store (DOS-A05 slice,
  Apalache-checked: .github/workflows/apalache.yml, scripts/apalache/run.sh).

  Real code modelled:
   * dos_pep::Pep::execute: clock (high-water `now`), check (the token is valid
     iff now <= expires_at), then spent.try_spend, then the effect runs only on
     Spend::First (crates/dos-pep/src/lib.rs).
   * SqliteSpentStore::try_spend: one IMMEDIATE transaction, INSERT on a
     PRIMARY KEY; First only once the insert is committed (synchronous=FULL);
     a duplicate key is AlreadySpent (crates/dos-store/src/sqlite.rs). One
     atomic step here: the transaction is serialised by SQLite's write lock.
   * purge_expired(now): DELETE rows with expires_at < now.
   * A crash of a PEP process loses its in-memory state; committed rows survive.

  Two PEP processes race on one token. Safety: SpendOnce (the effect runs at
  most once). It is checked bounded and as an INDUCTIVE invariant (unbounded).

  Purge contract (an assumption of this model, checked to be necessary): purge
  runs only when no request is between its check and its spend. The fixture
  "purge-unguarded" drops that guard and Apalache finds the double effect:
  a request checks at now = expiry, the row of an earlier spend is purged at
  now = expiry + 1, the request's INSERT then succeeds (First) and the effect
  runs twice. purge_expired has no production caller on rust/integrate today.
*)
EXTENDS Integers, Apalache

Procs    == {"p1", "p2"}
Exp      == 2          \* the token's expires_at
MaxClock == 4
ABSENT   == -1         \* no row for the token in the spent table

VARIABLES
  \* @type: Int;
  clock,               \* wall clock (the PEP's high-water `now`; never goes back)
  \* @type: Str -> Str;
  pc,                  \* idle | checked | first | done | refused
  \* @type: Str -> Int;
  seen,                \* the `now` a request was checked at
  \* @type: Int;
  row,                 \* committed spent row: expires_at, or ABSENT
  \* @type: Int;
  released             \* how many times the effect ran

vars == <<clock, pc, seen, row, released>>

Init ==
  /\ clock = 0
  /\ pc = [p \in Procs |-> "idle"]
  /\ seen = [p \in Procs |-> 0]
  /\ row = ABSENT
  /\ released = 0

Tick ==
  /\ clock < MaxClock
  /\ clock' = clock + 1
  /\ UNCHANGED <<pc, seen, row, released>>

\* check::run: the token is refused once now > expires_at.
Check(p) ==
  /\ pc[p] = "idle"
  /\ seen' = [seen EXCEPT ![p] = clock]
  /\ pc' = [pc EXCEPT ![p] = IF Exp < clock THEN "refused" ELSE "checked"]
  /\ UNCHANGED <<clock, row, released>>

\* try_spend: INSERT in one committed transaction.
Spend(p) ==
  /\ pc[p] = "checked"
  /\ IF row = ABSENT
       THEN /\ row' = Exp
            /\ pc' = [pc EXCEPT ![p] = "first"]
       ELSE /\ row' = row
            /\ pc' = [pc EXCEPT ![p] = "refused"]
  /\ UNCHANGED <<clock, seen, released>>

Effect(p) ==
  /\ pc[p] = "first"
  /\ released' = released + 1
  /\ pc' = [pc EXCEPT ![p] = "done"]
  /\ UNCHANGED <<clock, seen, row>>

\* The process dies and is restarted; the request may be retried. Committed
\* rows are durable (synchronous=FULL).
Crash(p) ==
  /\ pc[p] \in {"checked", "first"}
  /\ pc' = [pc EXCEPT ![p] = "idle"]
  /\ row' = row
  /\ UNCHANGED <<clock, seen, released>>

\* purge_expired(clock), under the contract: no request in flight.
PurgeGuard == \A p \in Procs : pc[p] /= "checked"
Purge ==
  /\ PurgeGuard
  /\ row' = IF row /= ABSENT /\ row < clock THEN ABSENT ELSE row
  /\ UNCHANGED <<clock, pc, seen, released>>

Next ==
  \/ Tick
  \/ Purge
  \/ \E p \in Procs : Check(p) \/ Spend(p) \/ Effect(p) \/ Crash(p)

\* ── Properties ──────────────────────────────────────────────────────────────
TypeOK ==
  /\ clock \in 0..MaxClock
  /\ pc \in [Procs -> {"idle", "checked", "first", "done", "refused"}]
  /\ seen \in [Procs -> 0..MaxClock]
  /\ row \in {ABSENT, Exp}
  /\ released \in 0..2

SpendOnce == released <= 1

Consumed == released = 1 \/ \E p \in Procs : pc[p] = "first"

\* Inductive strengthening of SpendOnce.
IndInv ==
  /\ TypeOK
  /\ SpendOnce
  /\ \A p, q \in Procs : (pc[p] = "first" /\ pc[q] = "first") => p = q
  /\ (\E p \in Procs : pc[p] = "first") => released = 0
  /\ Consumed => (row /= ABSENT \/ (Exp < clock /\ \A p \in Procs : pc[p] /= "checked"))
  /\ \A p \in Procs : pc[p] = "checked" => (seen[p] <= Exp /\ seen[p] <= clock)

\* Witnesses (must be VIOLATED): the effect runs; a second request is refused.
NeverReleased == released = 0
NeverRefusedAfterSpend == ~(released = 1 /\ \E p \in Procs : pc[p] = "refused")
=============================================================================
