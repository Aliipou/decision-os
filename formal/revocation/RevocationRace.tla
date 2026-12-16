---------------------------- MODULE RevocationRace ----------------------------
(* The mint / revoke / spend race of workstream A (E41, J3-05, J8-01).                  *)
(*                                                                                       *)
(* One registry: a revocation is one atomic step (under the registry lock) that marks     *)
(* the capability revoked and bumps the revocation epoch. One minter. One PEP call per    *)
(* token in TOKENS, following dos_pep::Pep::execute:                                      *)
(*   ReadEpoch: e1 := epoch                                                               *)
(*   Check:     row 21, refuse if revoked                                                 *)
(*   Spend:     one-time spend (a replay is refused)                                      *)
(*   After:     e2 := epoch; if e2 # e1, check again and refuse if revoked                *)
(*   Release:   the effect runs                                                           *)
(* After is the linearization point: the ghost sawRev[t] records whether the capability   *)
(* was revoked when it ran. In Rust nothing but the effect closure follows it.            *)
(*                                                                                       *)
(* Safety: NoReleaseAfterRevoke (no effect is released for a call whose linearization     *)
(* point came after the revocation), NoMintAfterRevoke, SpendOnce.                        *)
(* Recheck = FALSE is the mutant without the re-check; TLC finds the counterexample        *)
(* (revocation between Check and Spend): RevocationRaceNoRecheck.cfg.                     *)
EXTENDS Naturals

CONSTANTS TOKENS, Recheck

VARIABLES revoked, epoch, minted, spent, pc, e1, sawRev, mintRevoked

vars == <<revoked, epoch, minted, spent, pc, e1, sawRev, mintRevoked>>

Init ==
    /\ revoked = FALSE
    /\ epoch = 0
    /\ minted = {}
    /\ spent = {}
    /\ pc = [t \in TOKENS |-> "idle"]
    /\ e1 = [t \in TOKENS |-> 0]
    /\ sawRev = [t \in TOKENS |-> FALSE]
    /\ mintRevoked = FALSE

(* The holder revokes. There is no action that sets revoked back to FALSE.               *)
Revoke ==
    /\ ~revoked
    /\ revoked' = TRUE
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<minted, spent, pc, e1, sawRev, mintRevoked>>

(* The minter checks revocation before it signs (Minter::mint_with_chain).                *)
Mint(t) ==
    /\ pc[t] = "idle"
    /\ ~revoked
    /\ minted' = minted \cup {t}
    /\ mintRevoked' = (mintRevoked \/ revoked)
    /\ pc' = [pc EXCEPT ![t] = "minted"]
    /\ UNCHANGED <<revoked, epoch, spent, e1, sawRev>>

ReadEpoch(t) ==
    /\ pc[t] = "minted"
    /\ e1' = [e1 EXCEPT ![t] = epoch]
    /\ pc' = [pc EXCEPT ![t] = "check"]
    /\ UNCHANGED <<revoked, epoch, minted, spent, sawRev, mintRevoked>>

Check(t) ==
    /\ pc[t] = "check"
    /\ pc' = [pc EXCEPT ![t] = IF revoked THEN "refused" ELSE "spend"]
    /\ UNCHANGED <<revoked, epoch, minted, spent, e1, sawRev, mintRevoked>>

Spend(t) ==
    /\ pc[t] = "spend"
    /\ pc' = [pc EXCEPT ![t] = IF t \in spent THEN "refused" ELSE "after"]
    /\ spent' = spent \cup {t}
    /\ UNCHANGED <<revoked, epoch, minted, e1, sawRev, mintRevoked>>

After(t) ==
    /\ pc[t] = "after"
    /\ sawRev' = [sawRev EXCEPT ![t] = revoked]
    /\ pc' = [pc EXCEPT ![t] =
                IF Recheck /\ epoch # e1[t] /\ revoked THEN "refused" ELSE "release"]
    /\ UNCHANGED <<revoked, epoch, minted, spent, e1, mintRevoked>>

Release(t) ==
    /\ pc[t] = "release"
    /\ pc' = [pc EXCEPT ![t] = "done"]
    /\ UNCHANGED <<revoked, epoch, minted, spent, e1, sawRev, mintRevoked>>

Next ==
    \/ Revoke
    \/ \E t \in TOKENS : Mint(t) \/ ReadEpoch(t) \/ Check(t) \/ Spend(t) \/ After(t) \/ Release(t)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ revoked \in BOOLEAN
    /\ epoch \in 0..1
    /\ minted \subseteq TOKENS
    /\ spent \subseteq TOKENS
    /\ pc \in [TOKENS -> {"idle", "minted", "check", "spend", "after", "release", "done", "refused"}]

NoReleaseAfterRevoke == \A t \in TOKENS : pc[t] \in {"release", "done"} => ~sawRev[t]

NoMintAfterRevoke == ~mintRevoked

SpendOnce == \A t \in TOKENS : pc[t] \in {"release", "done"} => t \in spent

(* Reachability witness (checked by asserting its negation fails in the .cfg run notes): *)
(* some call releases. Stated as an invariant that must be VIOLATED.                     *)
NeverReleases == \A t \in TOKENS : pc[t] # "done"
=============================================================================
