--------------------------- MODULE SpentStoreDurable ---------------------------
(*
  The durable spent store with a high-water mark, as shipped in PR #42
  (crates/dos-store/src/{file,sqlite}.rs, crates/dos-core/src/store.rs), at the
  granularity of its durable steps, plus the PEP's effect. Target of the trace
  validation in crates/dos-lincheck (refine/trace-spentstore, owner limit L3).

  It is the successor of formal/persistence/SpentStore.tla (PR #43, verif/methods-a),
  which models the pre-#42 store: no mark, and purge only under the assumption that no
  request is in flight (PurgeGuard). The real #42 code purges while requests are in
  flight and relies on the mark instead, so real traces are not behaviours of that
  spec (see verif/refine-trace/findings.md); this module states the #42 protocol.

  Durable units. Every store step that changes durable state runs as a UNIT under the
  store's exclusive lock (file: the lock file; sqlite: BEGIN IMMEDIATE):
    Begin(p)      the unit starts (a snapshot is kept for a crash before commit)
    Mark(p, m)    the high-water mark is raised to m
    Spend(p, t, x, n, f, h)  try_spend_at(t, expires x, now n) decided: returned
                  first = f and high_water = h (atomic with the mark: mark' = max(mark, n))
    Del(p, t, c)  purge(cutoff c) deletes t's record; allowed only if the mark is
                  already above its expiry (invariant (c) of design/pep-durable-clock.md)
    End(p)        the unit is durable
    Undo(p)       the unit is abandoned with nothing durable
  A unit whose process crashed or failed is resolved by the environment: it either
  became durable or not (Resolve). Crash(p) forgets the PEP's in-memory grants.
  Effect(p, t)    the PEP ran the effect for t after p's spend of t returned First.
*)
EXTENDS Integers, FiniteSets

CONSTANTS
  Procs,          \* process/thread identities
  Tokens,         \* token ids
  Times,          \* times the model may use (only for the standalone model)
  Exp,            \* [Tokens -> Int]: the expiry of each token's signed decision (model)
  CheckMarkOnDel  \* TRUE: the shipped guard; FALSE: the RT-4 ordering bug (must break SpendOnce)

ABSENT == -1
NOMARK == -1

VARIABLES
  mark,      \* durable high-water mark (NOMARK if none)
  spent,     \* [Tokens -> expiry or ABSENT]: durable records
  open,      \* [Procs -> BOOLEAN]: p has a unit in progress
  snap,      \* [Procs -> <<mark, spent, grants>>]: state before p's open unit
  grants,    \* [Procs -> SUBSET Tokens]: First spends p holds in memory, effect not yet run
  effects    \* [Tokens -> Nat]: how often the effect ran

vars == <<mark, spent, open, snap, grants, effects>>

Max(a, b) == IF a >= b THEN a ELSE b

Init ==
  /\ mark = NOMARK
  /\ spent = [t \in Tokens |-> ABSENT]
  /\ open = [p \in Procs |-> FALSE]
  /\ snap = [p \in Procs |-> <<NOMARK, [t \in Tokens |-> ABSENT], {}>>]
  /\ grants = [p \in Procs |-> {}]
  /\ effects = [t \in Tokens |-> 0]

NoneOpen == \A q \in Procs : ~open[q]

Begin(p) ==
  /\ NoneOpen                                    \* the store lock is exclusive
  /\ open' = [open EXCEPT ![p] = TRUE]
  /\ snap' = [snap EXCEPT ![p] = <<mark, spent, grants[p]>>]
  /\ UNCHANGED <<mark, spent, grants, effects>>

Mark(p, m) ==
  /\ open[p]
  /\ m >= mark                                   \* the mark never goes back
  /\ mark' = m
  /\ UNCHANGED <<spent, open, snap, grants, effects>>

Spend(p, t, x, n, f, h) ==
  /\ open[p]
  /\ LET hw == Max(mark, n) IN
       /\ h = hw
       /\ mark' = hw
       /\ IF hw >= x
            THEN /\ f = FALSE                    \* expired at the mark: nothing created
                 /\ UNCHANGED <<spent, grants>>
            ELSE IF spent[t] = ABSENT
              THEN /\ f = TRUE                   \* the first spend
                   /\ spent' = [spent EXCEPT ![t] = x]
                   /\ grants' = [grants EXCEPT ![p] = @ \cup {t}]
              ELSE /\ f = FALSE                  \* a replay; a later expiry extends
                   /\ spent' = [spent EXCEPT ![t] = Max(@, x)]
                   /\ UNCHANGED grants
  /\ UNCHANGED <<open, snap, effects>>

Del(p, t, c) ==
  /\ open[p]
  /\ spent[t] /= ABSENT
  /\ spent[t] < c
  /\ CheckMarkOnDel => mark > spent[t]
  /\ spent' = [spent EXCEPT ![t] = ABSENT]
  /\ UNCHANGED <<mark, open, snap, grants, effects>>

End(p) ==
  /\ open[p]
  /\ open' = [open EXCEPT ![p] = FALSE]
  /\ UNCHANGED <<mark, spent, snap, grants, effects>>

Rollback(p) ==
  /\ open[p]
  /\ mark' = snap[p][1]
  /\ spent' = snap[p][2]
  /\ grants' = [grants EXCEPT ![p] = snap[p][3]]
  /\ open' = [open EXCEPT ![p] = FALSE]
  /\ UNCHANGED <<snap, effects>>

Undo(p) == Rollback(p)

\* The environment resolves a unit that will never be confirmed (crash or I/O error):
\* it became durable, or it did not.
Resolve(p) == End(p) \/ Rollback(p)

Crash(p) ==
  /\ grants' = [grants EXCEPT ![p] = {}]
  /\ UNCHANGED <<mark, spent, open, snap, effects>>

Effect(p, t) ==
  /\ ~open[p]
  /\ t \in grants[p]
  /\ grants' = [grants EXCEPT ![p] = @ \ {t}]
  /\ effects' = [effects EXCEPT ![t] = @ + 1]
  /\ UNCHANGED <<mark, spent, open, snap>>

\* ---- standalone model (TLC, small constants): every interleaving -------------------
Next ==
  \E p \in Procs :
    \/ Begin(p) \/ End(p) \/ Rollback(p) \/ Crash(p)
    \/ \E m \in Times : Mark(p, m)
    \/ \E t \in Tokens, n \in Times, f \in BOOLEAN, h \in Times :
         Spend(p, t, Exp[t], n, f, h)
    \/ \E t \in Tokens, c \in Times : Del(p, t, c)
    \/ \E t \in Tokens : Effect(p, t)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ mark \in Times \cup {NOMARK}
  /\ spent \in [Tokens -> Times \cup {ABSENT}]
  /\ open \in [Procs -> BOOLEAN]
  /\ grants \in [Procs -> SUBSET Tokens]

\* U-ONCE through the PEP: an effect runs at most once per token (one signed expiry per
\* token id, as a decision binds its token to one expiry).
SpendOnce == \A t \in Tokens : effects[t] <= 1

\* Witness (must be violated): the effect can run.
NeverEffect == \A t \in Tokens : effects[t] = 0
=============================================================================
