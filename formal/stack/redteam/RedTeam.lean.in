/-
Red-team of formal/stack/Stack.lean (branch rt/f1-stack). NOT standalone: it imports the
compiled Stack and Pep modules. Build (from formal/):
  lean +leanprover/lean4:v4.37.0 -o $B/Stack.olean stack/Stack.lean
  lean +leanprover/lean4:v4.37.0 -o $B/Pep.olean   pep/Pep.lean
  LEAN_PATH=$B lean +leanprover/lean4:v4.37.0 stack/RedTeam.lean
Every theorem below is a CONCRETE Impl/trace that satisfies all 13 hypotheses of
`Stack.no_unauthorized_effect` (so the theorem's conclusion holds) while an intended property
fails, or a model-vs-Rust mismatch.
-/
import Stack
import Pep
open Stack

namespace RedTeam

/-! ### RT-1 (S1) expiry is not part of the claim, and PepOblig does not force it.
`PepOblig` has no clause tying a grant to `t < d.body.exp`; `demoI` satisfies PepOblig and
grants a decision with exp = 100 at t = 1000 (an expired token), and an effect follows. The
design doc says "the PEP refuses expired tokens"; no obligation says so. -/
theorem rt1_expired_token_effect :
    ∃ c, Reach demoI c ∧ NoUnauthorizedEffect demoI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      Ev.spend 0 dOk 1000 .none true ∈ c.tr ∧ dOk.body.exp < 1000 := by
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := demoI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk 1000 .none r4 (Or.inl ⟨dOk, by simp [dOk], rfl⟩)
  have r6 := Reach.execWal _ dOk (7 : Nat) r5 ⟨0, 1000, .none, by
      simp [demoI, dOk, bOk, permitting]⟩ (by
    refine ⟨rfl, ?_, ?_, ?_⟩ <;> intro _ h <;> simp at h)
  exact ⟨_, r6, demo_safe _ r6, by simp [dOk, bOk], by simp [demoI, dOk, bOk, permitting],
    by simp [dOk, bOk]⟩

/-! ### RT-2 (S1) the adversary picks the clock of every authority check; AuthGood has no time.
`expI`: the capability is valid only for t < 10. All 13 obligations hold. The authority check is
run at t = 0 (adversary-chosen, `Reach.auth` quantifies over `t`), the decision is spent at
t = 1000, and the effect runs although `authEval _ 1000 7 none = false` for every credential.
The theorem needs only `∃ cr t, auth a cr t none true ∈ pre`: no relation of `t` to the
spend/effect time, so expiry and revocation of the chain cannot be expressed or protected. -/
abbrev expI : Impl demoS :=
  { demoI with authEval := fun _ t a f => decide (f = .none ∧ a = 7 ∧ t < 10) }

theorem exp_auth : AuthOblig demoS expI.authEval expI.leaf := by
  intro _ _ a h
  have ha : a = 7 := by simp [expI] at h; exact h.1
  subst ha
  exact ⟨rfl, rfl, ⟨true, fun r => r = 0, fun x => x = 7⟩, rfl, fun _ h => h, fun _ h => h⟩

theorem exp_failclosed : FailClosed expI := by
  intro f hf
  refine ⟨fun a => by simp [expI, demoI, hf], fun _ _ a => by simp [expI, hf], ?_⟩
  intro st t d
  simp [expI, demoI, hf]

theorem exp_pep : PepOblig expI :=
  ⟨demo_pep.grant, demo_pep.held_new, demo_pep.held_spend, demo_pep.held_tick, demo_pep.refuse⟩

theorem exp_safe : ∀ c, Reach expI c → NoUnauthorizedEffect expI c :=
  no_unauthorized_effect expI demo_fdk exp_auth demo_kernel exp_pep demo_persist exp_failclosed
    demo_exec demo_mediation demo_canon demo_audit demo_euf demo_fpcr demo_crash

theorem rt2_stale_authority_effect :
    ∃ c, Reach expI c ∧ NoUnauthorizedEffect expI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      Ev.spend 0 dOk 1000 .none true ∈ c.tr ∧
      (∀ cr, expI.authEval cr 1000 7 .none = false) := by
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := expI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [expI, demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [expI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk 1000 .none r4 (Or.inl ⟨dOk, by simp [dOk], rfl⟩)
  have r6 := Reach.execWal _ dOk (7 : Nat) r5 ⟨0, 1000, .none, by
      simp [expI, demoI, dOk, bOk, permitting]⟩ (by
    refine ⟨rfl, ?_, ?_, ?_⟩ <;> intro _ h <;> simp at h)
  exact ⟨_, r6, exp_safe _ r6, by simp [dOk, bOk], by simp [expI, demoI, dOk, bOk, permitting],
    fun _ => by simp [expI]⟩

/-! ### RT-3 (S2) the "OR reconciliation" disjunct is satisfiable with the log empty, forever.
`execAuditFail` has no precondition that an audit write failed, so an executor may always take
it. The resulting effect has zero audit entries, `recon` is only a trace event (no store, no
resolution transition), and `ExecOblig` forbids any later exec of that token, so no step of the
model ever audits it. The conclusion still holds. -/
theorem rt3_recon_only :
    ∃ c, Reach demoI c ∧ NoUnauthorizedEffect demoI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      Ev.recon 1 7 ∈ c.tr ∧ demoI.lEntries c.log = [] ∧ ¬ demoI.exec c.tr dOk 7 := by
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := demoI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r5 := Reach.spend _ 0 dOk 5 .none r4 (Or.inl ⟨dOk, by simp [dOk], rfl⟩)
  have r6 := Reach.execAuditFail _ dOk (7 : Nat) r5 ⟨0, 5, .none, by
      simp [demoI, dOk, bOk, permitting]⟩ (by
    refine ⟨rfl, ?_, ?_, ?_⟩ <;> intro _ h <;> simp at h)
  refine ⟨_, r6, demo_safe _ r6, by simp [dOk, bOk], by simp [dOk, bOk], rfl, ?_⟩
  intro h
  exact h.2.2.1 7 (by simp [dOk, bOk])

/-! ### RT-4 (S1, model vs Rust) `pRecover := id` assumes the PEP clock is durable.
`Discharge.lean.in` sets `pRecover := fun st => st`, and `Pep.Held` includes `exp ≤ st.clock`.
In Rust, `dos-pep/src/lib.rs` keeps `high_water: AtomicI64::new(i64::MIN)` in process memory,
`now` is a caller parameter, and `SqliteSpentStore::purge_expired(now)` deletes records with a
caller-supplied `now`. Model of that: a restart resets the clock. Then purge (t = 11) + restart
+ a request carrying an earlier `now` grants the same token twice, and `Held` is not preserved
(PersistOblig fails for the Rust-like recover). With the durable clock the replay is refused. -/
def restart (st : Pep.State) : Pep.State := ⟨st.spent, -1000⟩

theorem rt4_restart_double_grant :
    let s1 := Pep.step Pep.st0 0 (Pep.Op.spend 1 10 false)
    let s2 := Pep.step s1.1 11 Pep.Op.gc
    let s3 := restart s2.1
    let s4 := Pep.step s3 0 (Pep.Op.spend 1 10 false)
    s1.2 = true ∧ s4.2 = true ∧
      (Pep.step s2.1 0 (Pep.Op.spend 1 10 false)).2 = false := by
  decide

theorem rt4_persist_fails :
    ¬ ∀ st (id : Nat) (e : Int), Pep.Held id e st → Pep.Held id e (restart st) := by
  intro h
  have := h ⟨[], 10⟩ 1 5 (Or.inr (by decide))
  rcases this with h1 | h1
  · simp [restart] at h1
  · simp [restart] at h1

end RedTeam

#print axioms RedTeam.rt1_expired_token_effect
#print axioms RedTeam.rt2_stale_authority_effect
#print axioms RedTeam.rt3_recon_only
#print axioms RedTeam.rt4_restart_double_grant
#print axioms RedTeam.rt4_persist_fails
