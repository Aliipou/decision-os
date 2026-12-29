/-
Red-team round 4 of formal/stack/Stack.lean at 4413809 (branch rt/f1-stack). Imports the compiled
Stack module (lean +leanprover/lean4:v4.37.0 -o $B/Stack.olean stack/Stack.lean ;
LEAN_PATH=$B lean +leanprover/lean4:v4.37.0 stack/RedTeam4.lean).
-/
import Stack
open Stack

namespace RedTeam4

/-! ### RT4-1 (S1) nothing makes the durable mark advance, so the clock can roll back.
`PepOblig.clock` is `t ≤ pNow ∧ pMark ≤ pNow`, but no clause says a spend raises `pMark` to the
call's clock. `noMarkI` keeps the mark constant (-10^9). The first call has caller time 2000 and
grants token 2; the next call has caller time 0 and is granted token 1 (expiry 100, long expired
by the store's own earlier evidence of time 2000), and its effect runs. All 11 obligations hold
(including `PepOblig`), and `NoUnauthorizedEffect` holds because it only says `te < exp` for the
call's own `te = 0`. Rust's `try_spend_at` raises the durable mark to `now` in the same
transaction (`write_mark(high_water)`), which is exactly the missing obligation. -/
abbrev noMarkI : Impl demoS :=
  { demoI with
    pMark := fun _ => -1000000000
    pNow := fun _ t => max t (-1000000000)
    pSpend := fun st te d av fa f =>
      if passes d av fa f ∧ te < d.body.exp ∧ -1000000000 < d.body.exp ∧ d.body.tok ∉ st.1
      then ((d.body.tok :: st.1, st.2), true) else (st, false) }

theorem nomark_pep : PepOblig noMarkI where
  grant := by
    intro st t d av fa h
    simp only [noMarkI] at h
    split at h
    · rename_i hc
      exact ⟨hc.1.2.1, hc.1.2.2.1, hc.1.2.2.2.1, hc.1.2.2.2.2.1, hc.1.2.2.2.2.2.1,
        hc.1.2.2.2.2.2.2, hc.2.1, hc.2.2.1⟩
    · cases h
  clock := fun _ t => ⟨Int.le_max_left _ _, Int.le_max_right _ _⟩
  held_new := by
    intro st t d av fa f h
    simp only [noMarkI] at h ⊢
    split at h
    · rename_i hc; rw [if_pos hc]; exact List.mem_cons_self ..
    · cases h
  keep_spend := by
    intro st t d av fa f tok e h
    simp only [Held, noMarkI] at h ⊢
    split
    · rcases h with h | h
      · exact Or.inl (List.mem_cons_of_mem _ h)
      · exact Or.inr h
    · exact h
  keep_tick := fun _ _ _ _ _ h => h
  refuse := by
    intro st t d av fa f h
    simp only [noMarkI] at h ⊢
    split
    · rename_i hc; exact absurd h hc.2.2.2
    · rfl

theorem nomark_failclosed : FailClosed noMarkI := by
  intro f hf
  refine ⟨fun a => by simp [demoI, hf], fun _ _ _ a => by simp [demoI, hf], ?_⟩
  intro st t d av fa
  simp [noMarkI, passes, hf]

theorem nomark_persist : PersistOblig noMarkI := fun _ _ _ h => h

theorem nomark_safe : ∀ c, Reach noMarkI c → NoUnauthorizedEffect noMarkI c := fun c hr =>
  no_unauthorized_effect noMarkI demo_fdk demo_auth demo_kernel nomark_pep nomark_persist
    nomark_failclosed demo_exec demo_mediation demo_canon demo_audit demo_euf c hr
    (fp_id_nocoll noMarkI c.tr)

def b2 : Body := ⟨7, .allow, .allow, .allow, 2, 100000⟩
def d2 : Decision (Sum Body Body) := ⟨b2, Sum.inl b2⟩

theorem rt4_1_clock_rollback :
    ∃ c, Reach noMarkI c ∧ NoUnauthorizedEffect noMarkI c ∧ Ev.effect (7 : Nat) (some 1) ∈ c.tr ∧
      ∃ post pre, c.tr = post ++ Ev.spend 0 dOk 0 .none true :: pre ∧
        Ev.spend 0 d2 2000 .none true ∈ pre ∧ dOk.body.exp ≤ 2000 := by
  have r1 := Reach.request _ (7 : Nat) () (Reach.init (I := noMarkI))
  have r2 := Reach.legit _ (7 : Nat) () .none r1 (by simp)
  have r3 := Reach.auth _ (7 : Nat) () 0 .none r2 (by simp)
  have r4 := Reach.sign _ bOk r3 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, bOk], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h)
  have r4b := Reach.sign _ b2 r4 (by
    refine ⟨⟨7, .none, rfl, by simp [demoI, b2], fun _ => ⟨(), 0, .none, ?_⟩⟩, ?_⟩
    · simp [demoI]
    · intro d h; simp at h; subst h; simp [bOk, b2])
  have r5 := Reach.spend _ 0 d2 (7 : Nat) () 2000 .none 2000 true true ([2], 0) r4b
    (Or.inl ⟨d2, by simp [d2], rfl⟩) (by decide) (by decide) (by decide)
  have r6 := Reach.spend _ 0 dOk (7 : Nat) () 0 .none 0 true true ([1, 2], 0) r5
    (Or.inl ⟨dOk, by simp [dOk], rfl⟩) (by decide) (by decide) (by decide)
  have r7 := Reach.prepare _ dOk (7 : Nat) r6 (by simp) rfl
  have r8 := Reach.effect _ dOk (7 : Nat) r7 (by simp [dOk, bOk])
  exact ⟨_, r8, nomark_safe _ r8, by simp [dOk, bOk],
    [Ev.effect 7 (some 1), Ev.prep 1 7], _, rfl, by simp [d2, b2], by decide⟩

/-! ### RT4-2 (S3) `AuditOblig` admits a failed write that still appends, so the model hides a
second ran-outcome entry.
`AuditOblig` constrains only SUCCESSFUL writes. `Reach.auditFail` discards the returned log, so
the model's log is untouched by a failed write. `lossyI`'s sink appends the entry and then
reports failure (fsync error after write, crash after append): it meets `AuditOblig`, and a
reconcile retry gives two entries for one (token, fingerprint) in the sink's own state, while the
model's `cnt = 1` claim never sees it. -/
abbrev lossyI : Impl demoS :=
  { demoI with lWrite := fun l e f => (l ++ [e], decide (f = .none)) }

theorem lossy_audit : AuditOblig lossyI := by
  refine ⟨rfl, ?_, fun _ _ => by simp [lossyI]⟩
  intro l e f h
  simp only [lossyI] at h ⊢

theorem rt4_2_failed_write_duplicates :
    AuditOblig lossyI ∧
    lossyI.lEntries (lossyI.lWrite (lossyI.lWrite [] (1, 7) .timeout).1 (1, 7) .none).1
      = [(1, 7), (1, 7)] := ⟨lossy_audit, by decide⟩

end RedTeam4

#print axioms RedTeam4.rt4_1_clock_rollback
#print axioms RedTeam4.rt4_2_failed_write_duplicates
