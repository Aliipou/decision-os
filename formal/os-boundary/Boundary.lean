/-
Lean 4 model of the OS boundary for tool processes (MEDIATION-01, design/os-boundary.md,
crates/dos-exec/src/boundary/). Core Lean only.

A tool process and everything it starts issue operations to the kernel. An operation has one
effect: a message on the PEP channel (the stdio pipes to the proxy), a change inside the
tool's own workdir, a new process, nothing, or an effect on a resource of the world outside
(a file outside the workdir, the network, another process, IPC). A confined process may only
do what all four layers permit: Landlock, seccomp, the network namespace and the separate
credentials. The kernel is not modelled; what we trust it to enforce is stated as the named
hypotheses in `Enforces` (the trusted base of the design):

  * `landlock_fs`: Landlock refuses every file effect outside the workdir (write, truncate,
    link, rename) and every read outside the read roots;
  * `seccomp_netns_net`: with the seccomp socket filter (AF_UNIX only) and an empty network
    namespace, no operation reaches the network;
  * `seccomp_landlock_creds_proc`: with ptrace and process_vm_* not allowed, Landlock's ptrace
    scoping and `/proc` unreadable, and a separate uid, no operation reaches another process;
  * `seccomp_netns_ipc`: SysV/POSIX IPC calls are not allowed and abstract UNIX sockets are per
    network namespace, so no operation reaches IPC state of the gateway;
  * `inherit`: a child of a confined process is confined (Landlock domains, seccomp filters,
    namespaces, credentials and no_new_privs survive fork and execve).

Results:
  * `confined_permitted_not_world`: a permitted operation of a confined process has no effect
    on the world;
  * `reach_all_confined`: every process descended from a confined tool is confined;
  * `confined_external_effects_via_pep` (main): on every reachable trace, every external
    effect (one that leaves the sandbox) was issued via the PEP channel, i.e. the set of
    external effects reachable by a confined process is a subset of the PEP-channel effects;
  * `strict_start_never_free`: the fail-closed start yields a confined process or none;
  * `witness_pep_reachable`, `witness_unconfined_escapes`: the model is not vacuous (a confined
    tool can still talk to the PEP, and without the boundary a world effect is reachable).

Not modelled: kernel bugs, side channels, denial of service, the gateway's own correctness.
-/

namespace OsBoundary

inductive Resource where
  | file (path : Nat)
  | net (addr : Nat)
  | proc (pid : Nat)
  | ipc (key : Nat)

inductive Effect where
  /-- A message on the PEP channel (the tool's stdout/stderr pipes to the proxy). -/
  | pep (msg : Nat)
  /-- A change inside the tool's own workdir. -/
  | internal (path : Nat)
  /-- An effect on the world outside the sandbox. -/
  | world (r : Resource)
  | spawn
  | none

inductive Label where
  | confined
  | free

/-- The kernel's four checks for a confined process, the effect of each operation, and the
label a child process gets from its parent. -/
structure Kernel (Op : Type) where
  effect : Op → Effect
  landlock : Op → Prop
  seccomp : Op → Prop
  netns : Op → Prop
  creds : Op → Prop
  childLabel : Label → Label

/-- What the kernel lets a process with this label do. -/
def Kernel.permits {Op : Type} (K : Kernel Op) : Label → Op → Prop
  | .confined, op => K.landlock op ∧ K.seccomp op ∧ K.netns op ∧ K.creds op
  | .free, _ => True

/-- The kernel-enforcement hypotheses (trusted base). -/
structure Enforces {Op : Type} (K : Kernel Op) : Prop where
  landlock_fs : ∀ op p, K.landlock op → K.effect op ≠ .world (.file p)
  seccomp_netns_net : ∀ op a, K.seccomp op → K.netns op → K.effect op ≠ .world (.net a)
  seccomp_landlock_creds_proc :
    ∀ op q, K.seccomp op → K.landlock op → K.creds op → K.effect op ≠ .world (.proc q)
  seccomp_netns_ipc : ∀ op k, K.seccomp op → K.netns op → K.effect op ≠ .world (.ipc k)
  inherit : K.childLabel .confined = .confined

/-- Reachable states from a tool started with label `l0`: the labels of the tool and its
descendants, and the effects emitted so far (newest first). -/
inductive Reach {Op : Type} (K : Kernel Op) (l0 : Label) : List Label → List Effect → Prop
  | init : Reach K l0 [l0] []
  | act {ps es l} (op : Op) :
      Reach K l0 ps es → l ∈ ps → K.permits l op → Reach K l0 ps (K.effect op :: es)
  | fork {ps es l} : Reach K l0 ps es → l ∈ ps → Reach K l0 (K.childLabel l :: ps) (.spawn :: es)

/-- Effects that leave the sandbox. -/
def External : Effect → Prop
  | .pep _ => True
  | .world _ => True
  | _ => False

/-- Effects issued via the PEP channel. -/
def ViaPep : Effect → Prop
  | .pep _ => True
  | _ => False

theorem confined_permitted_not_world {Op : Type} (K : Kernel Op) (h : Enforces K) (op : Op)
    (hp : K.permits .confined op) (r : Resource) : K.effect op ≠ .world r := by
  obtain ⟨hl, hs, hn, hc⟩ := hp
  cases r with
  | file p => exact h.landlock_fs op p hl
  | net a => exact h.seccomp_netns_net op a hs hn
  | proc q => exact h.seccomp_landlock_creds_proc op q hs hl hc
  | ipc k => exact h.seccomp_netns_ipc op k hs hn

theorem reach_all_confined {Op : Type} (K : Kernel Op) (h : Enforces K) {ps : List Label}
    {es : List Effect} (hr : Reach K .confined ps es) : ∀ l, l ∈ ps → l = .confined := by
  induction hr with
  | init =>
    intro l hl
    cases hl with
    | head => rfl
    | tail _ h' => cases h'
  | act _ _ _ _ ih => exact ih
  | fork _ hmem ih =>
    intro l hl
    cases hl with
    | head =>
      rw [ih _ hmem]
      exact h.inherit
    | tail _ h' => exact ih l h'

theorem confined_external_effects_via_pep {Op : Type} (K : Kernel Op) (h : Enforces K)
    {ps : List Label} {es : List Effect} (hr : Reach K .confined ps es) :
    ∀ e, e ∈ es → External e → ViaPep e := by
  induction hr with
  | init =>
    intro e he
    cases he
  | act op hr' hmem hp ih =>
    intro e he hext
    cases he with
    | head =>
      have hc := reach_all_confined K h hr' _ hmem
      subst hc
      have hnw := confined_permitted_not_world K h op hp
      revert hext hnw
      cases K.effect op with
      | pep m => intro _ _; exact True.intro
      | internal _ => intro hx; exact False.elim hx
      | world r => intro _ hnw; exact False.elim (hnw r rfl)
      | spawn => intro hx; exact False.elim hx
      | none => intro hx; exact False.elim hx
    | tail _ h' => exact ih e h' hext
  | fork _ _ ih =>
    intro e he hext
    cases he with
    | head => exact False.elim hext
    | tail _ h' => exact ih e h' hext

/-- The fail-closed start: if any layer could not be set up, no process at all. -/
def strictStart (layersOk : Bool) : Option Label :=
  if layersOk then some .confined else none

theorem strict_start_never_free (b : Bool) : strictStart b ≠ some .free := by
  cases b <;> simp [strictStart]

/-- A kernel with one operation per effect kind, where the layers refuse exactly the world
effects. -/
def demo : Kernel Effect where
  effect := id
  landlock := fun e => ∀ p, e ≠ .world (.file p) ∧ e ≠ .world (.proc p)
  seccomp := fun e => ∀ a, e ≠ .world (.net a) ∧ e ≠ .world (.proc a) ∧ e ≠ .world (.ipc a)
  netns := fun _ => True
  creds := fun _ => True
  childLabel := id

theorem demo_enforces : Enforces demo where
  landlock_fs := fun _ p hl => (hl p).1
  seccomp_netns_net := fun _ a hs _ => (hs a).1
  seccomp_landlock_creds_proc := fun _ q hs _ _ => (hs q).2.1
  seccomp_netns_ipc := fun _ k hs _ => (hs k).2.2
  inherit := rfl

theorem witness_pep_reachable : Reach demo .confined [.confined] [.pep 7] := by
  refine Reach.act (l := .confined) (Effect.pep 7) Reach.init (List.Mem.head _) ?_
  refine ⟨fun p => ⟨?_, ?_⟩, fun a => ⟨?_, ?_, ?_⟩, trivial, trivial⟩ <;> intro hx <;> cases hx

theorem witness_unconfined_escapes :
    Reach demo .free [.free] [.world (.file 0)] ∧ External (.world (.file 0)) ∧
      ¬ ViaPep (.world (.file 0)) :=
  ⟨Reach.act (l := .free) (Effect.world (.file 0)) Reach.init (List.Mem.head _) trivial,
    trivial, fun hx => hx⟩

end OsBoundary
