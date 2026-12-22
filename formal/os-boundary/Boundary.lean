/-
Lean 4 model of the OS boundary for tool processes (MEDIATION-01, design/os-boundary.md,
crates/dos-exec/src/boundary/). Core Lean only. Round 2 (red-team finding RT37-1).

A tool process and everything it starts issue operations to the kernel. Each operation has
one effect: a message on the PEP channel, a change inside the tool's own workdir, a new
process, nothing, or an effect on a resource of the world outside. The world has six
resource classes: files, network endpoints, other processes, SysV/POSIX IPC objects,
**pathname IPC endpoints** (an `AF_UNIX` socket bound to a path: a gateway socket, the D-Bus
system bus, ...) and **whatever an inherited descriptor refers to**.

Each operation also names what it acts through (`Via`): a filesystem path, a socket address
(any family: pathname, abstract, inet), a descriptor it holds, another process's id, an IPC
key, a file watch, or nothing outside itself.

Round 1 stated over-strong hypotheses (`landlock_fs`: Landlock refuses every file effect;
`seccomp_netns_net`, `seccomp_netns_ipc`: the AF_UNIX-only socket filter plus a new
network namespace leave no route out) over a resource type with no class for pathname
sockets.
RT37-1 showed them wrong on a real kernel: `connect()` to a pathname socket is not a Landlock
access right before ABI 9, a network namespace scopes only abstract names, and the filter
allowed AF_UNIX. `old_hyps_hold_yet_rt37_escapes` and `old_landlock_fs_refuted_by_rt37`
record that.

Round 2 hypotheses (`Enforces`). Each is either the kernel's own semantics (`reach`,
`fd_world_inherited`) or one mechanism the kernel enforces at Landlock ABI 3 with the shipped
configuration:

  * `reach` (kernel semantics): an operation only affects a world resource of a class its
    `Via` reaches: a path reaches files (FIFOs and `/proc/<pid>/*` are files; `open` on a
    socket path fails with ENXIO); a socket address reaches the network, pathname IPC and
    IPC; a held descriptor reaches only what it refers to; a pid reaches that process; an
    IPC key reaches IPC; a watch observes files;
  * `seccomp_no_sockaddr`: the seccomp allowlist has no call that creates an addressable
    socket or names an address (`socket`, `connect`, `bind`, `listen`, `accept*`, `sendto`,
    `sendmsg`, ...). The one socket call left, `socketpair(AF_UNIX, SOCK_SEQPACKET)` with
    `recvfrom` (std's spawn channel), is `Via.own`: both ends belong to the caller and a
    seqpacket socket ignores destination addresses;
  * `seccomp_no_sysv`, `seccomp_no_watch`: no SysV/POSIX IPC call, no inotify/fanotify;
  * `landlock_path` (exactly the ABI 3 filesystem rights): a path operation does not affect a
    file outside the workdir and the read roots;
  * `creds_pid`: a pid operation does not affect another process (ptrace and process_vm_* are
    not allowed; signals across uids are refused; each concurrent tool has its own uid);
  * `fd_world_inherited` (kernel semantics: a descriptor the tool opened itself was checked
    by Landlock at open, so only an inherited one can reach outside) and
    `inherited_only_pep` (the gateway's spawn: the PEP pipes at fds 0-2 are the only
    inheritable descriptors, otherwise it refuses);
  * `inherit`: a child of a confined process is confined.

The network namespace is kept in the code as defence in depth and in `permits`, but no
result depends on it any more.

Results:
  * `confined_permitted_not_world`: a permitted operation of a confined process has no effect
    on the world;
  * `reach_all_confined`: every process descended from a confined tool is confined;
  * `confined_external_effects_via_pep` (main): on every reachable trace, every external
    effect was issued via the PEP channel;
  * `rt37_connect_not_permitted`: the RT37-1 operation is not permitted for a confined tool;
  * `old_hyps_hold_yet_rt37_escapes`, `old_landlock_fs_refuted_by_rt37`: the round-1
    hypothesis set did not exclude RT37-1 (counterexample models);
  * `strict_start_never_free`;
  * `demo_enforces`, `witness_pep_reachable`, `witness_unconfined_escapes`,
    `witness_rt37_refused`: the hypotheses are satisfiable, a confined tool still talks to
    the PEP, without the boundary the RT37-1 effect is reachable, and with it it is not.

Not modelled: kernel bugs, side channels, denial of service, the gateway's own correctness,
and the refinement from the Rust code to this model: the hypotheses are tested against the
code (crates/dos-exec/tests/os_boundary_*.rs, rt37_unix_socket.rs), not proved.
-/

namespace OsBoundary

inductive Resource where
  | file (path : Nat)
  | net (addr : Nat)
  | proc (pid : Nat)
  | ipc (key : Nat)
  /-- A pathname IPC endpoint: an `AF_UNIX` socket bound to a filesystem path. -/
  | ipcPath (path : Nat)
  /-- Whatever an inherited descriptor `fd` refers to. -/
  | inheritedFd (fd : Nat)

inductive Effect where
  /-- A message on the PEP channel (the tool's stdio pipes to the proxy). -/
  | pep (msg : Nat)
  /-- A change inside the tool's own workdir. -/
  | internal (path : Nat)
  /-- An effect on the world outside the sandbox. -/
  | world (r : Resource)
  | spawn
  | none

/-- What an operation acts through. -/
inductive Via where
  | path
  | sockAddr
  | fd (n : Nat)
  | pid
  | sysv
  | watch
  | own

/-- The kernel's semantics: which world resources an operation through a `Via` can affect
at all, whatever the configuration. -/
inductive Reaches : Via → Resource → Prop where
  | path_file (p : Nat) : Reaches .path (.file p)
  | sock_net (a : Nat) : Reaches .sockAddr (.net a)
  | sock_path (p : Nat) : Reaches .sockAddr (.ipcPath p)
  | sock_ipc (k : Nat) : Reaches .sockAddr (.ipc k)
  | fd_inherited (n : Nat) : Reaches (.fd n) (.inheritedFd n)
  | pid_proc (q : Nat) : Reaches .pid (.proc q)
  | sysv_ipc (k : Nat) : Reaches .sysv (.ipc k)
  | watch_file (p : Nat) : Reaches .watch (.file p)

inductive Label where
  | confined
  | free

/-- The kernel's checks for a confined process, the effect and channel of each operation,
the descriptors a tool inherits, and the label a child process gets from its parent. -/
structure Kernel (Op : Type) where
  effect : Op → Effect
  via : Op → Via
  landlock : Op → Prop
  seccomp : Op → Prop
  netns : Op → Prop
  creds : Op → Prop
  inherited : Nat → Prop
  pepFd : Nat → Prop
  childLabel : Label → Label

/-- What the kernel lets a process with this label do. -/
def Kernel.permits {Op : Type} (K : Kernel Op) : Label → Op → Prop
  | .confined, op => K.landlock op ∧ K.seccomp op ∧ K.netns op ∧ K.creds op
  | .free, _ => True

/-- The kernel-enforcement hypotheses at Landlock ABI 3 (trusted base), round 2. -/
structure Enforces {Op : Type} (K : Kernel Op) : Prop where
  reach : ∀ op r, K.effect op = .world r → Reaches (K.via op) r
  seccomp_no_sockaddr : ∀ op, K.seccomp op → K.via op ≠ .sockAddr
  seccomp_no_sysv : ∀ op, K.seccomp op → K.via op ≠ .sysv
  seccomp_no_watch : ∀ op, K.seccomp op → K.via op ≠ .watch
  landlock_path : ∀ op p, K.landlock op → K.via op = .path → K.effect op ≠ .world (.file p)
  creds_pid : ∀ op q, K.seccomp op → K.creds op → K.via op = .pid →
    K.effect op ≠ .world (.proc q)
  fd_world_inherited : ∀ op n, K.via op = .fd n → K.effect op = .world (.inheritedFd n) →
    K.inherited n ∧ ¬ K.pepFd n
  inherited_only_pep : ∀ n, K.inherited n → K.pepFd n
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
  obtain ⟨hl, hs, _, hc⟩ := hp
  intro he
  have hr := h.reach op r he
  generalize hv : K.via op = v at hr
  cases hr with
  | path_file p => exact h.landlock_path op p hl hv he
  | sock_net _ => exact h.seccomp_no_sockaddr op hs hv
  | sock_path _ => exact h.seccomp_no_sockaddr op hs hv
  | sock_ipc _ => exact h.seccomp_no_sockaddr op hs hv
  | fd_inherited n =>
    have hfd := h.fd_world_inherited op n hv he
    exact hfd.2 (h.inherited_only_pep n hfd.1)
  | pid_proc q => exact h.creds_pid op q hs hc hv he
  | sysv_ipc _ => exact h.seccomp_no_sysv op hs hv
  | watch_file _ => exact h.seccomp_no_watch op hs hv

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

/-- RT37-1 under round 2: an operation through a socket address (the confined `connect()` to
a pathname socket) is not permitted for a confined process. -/
theorem rt37_connect_not_permitted {Op : Type} (K : Kernel Op) (h : Enforces K) (op : Op)
    (hv : K.via op = .sockAddr) : ¬ K.permits .confined op :=
  fun hp => h.seccomp_no_sockaddr op hp.2.1 hv

/-- The fail-closed start: if any layer could not be set up, no process at all. -/
def strictStart (layersOk : Bool) : Option Label :=
  if layersOk then some .confined else none

theorem strict_start_never_free (b : Bool) : strictStart b ≠ some .free := by
  cases b <;> simp [strictStart]

/-! ## Round 1 hypotheses and the RT37-1 counterexample -/

/-- The round-1 kernel: no notion of what an operation acts through or of inherited
descriptors. -/
structure OldKernel (Op : Type) where
  effect : Op → Effect
  landlock : Op → Prop
  seccomp : Op → Prop
  netns : Op → Prop
  creds : Op → Prop
  childLabel : Label → Label

def OldKernel.permits {Op : Type} (K : OldKernel Op) : Label → Op → Prop
  | .confined, op => K.landlock op ∧ K.seccomp op ∧ K.netns op ∧ K.creds op
  | .free, _ => True

/-- The round-1 hypothesis set, verbatim. -/
structure OldEnforces {Op : Type} (K : OldKernel Op) : Prop where
  landlock_fs : ∀ op p, K.landlock op → K.effect op ≠ .world (.file p)
  seccomp_netns_net : ∀ op a, K.seccomp op → K.netns op → K.effect op ≠ .world (.net a)
  seccomp_landlock_creds_proc :
    ∀ op q, K.seccomp op → K.landlock op → K.creds op → K.effect op ≠ .world (.proc q)
  seccomp_netns_ipc : ∀ op k, K.seccomp op → K.netns op → K.effect op ≠ .world (.ipc k)
  inherit : K.childLabel .confined = .confined

/-- The RT37-1 scenario on the round-1 configuration at Landlock ABI 3..8: the one operation
is `connect()` to the gateway's 0666 pathname socket. Landlock does not check it (no access
right before ABI 9), the seccomp filter allowed AF_UNIX `socket` + `connect`, a
network namespace scopes only abstract names, not pathname sockets, and DAC allows it. Its
effect is on a pathname IPC endpoint of the gateway. -/
def rt37Old : OldKernel Unit where
  effect := fun _ => .world (.ipcPath 0)
  landlock := fun _ => True
  seccomp := fun _ => True
  netns := fun _ => True
  creds := fun _ => True
  childLabel := id

/-- Every round-1 hypothesis holds of the RT37-1 kernel, yet a confined tool's permitted
operation has an external effect that is not via the PEP: the round-1 set did not exclude
RT37-1 (the round-1 theorem held only because its resource type had no class for the
endpoint). -/
theorem old_hyps_hold_yet_rt37_escapes :
    OldEnforces rt37Old ∧ rt37Old.permits .confined () ∧
      External (rt37Old.effect ()) ∧ ¬ ViaPep (rt37Old.effect ()) := by
  refine ⟨⟨?_, ?_, ?_, ?_, rfl⟩, ⟨trivial, trivial, trivial, trivial⟩, trivial, fun hx => hx⟩
  · intro _ _ _ he; cases he
  · intro _ _ _ _ he; cases he
  · intro _ _ _ _ _ he; cases he
  · intro _ _ _ _ he; cases he

/-- In the round-1 vocabulary a pathname socket is a file (it has a path). Then the RT37-1
kernel, where Landlock permits the connect, refutes `landlock_fs`: no faithful model of the
real kernel at ABI 3..8 with the round-1 configuration satisfies the round-1 hypotheses. -/
def rt37OldAsFile : OldKernel Unit :=
  { rt37Old with effect := fun _ => .world (.file 0) }

theorem old_landlock_fs_refuted_by_rt37 : ¬ OldEnforces rt37OldAsFile :=
  fun h => h.landlock_fs () 0 trivial rfl

/-! ## Non-vacuity -/

/-- Operations of the demo kernel: (via, effect) pairs the kernel semantics allow, where a
descriptor never reaches the world (the only inherited one, fd 0, is the PEP channel). -/
def DemoOp : Type :=
  { o : Via × Effect // (∀ r, o.2 = .world r → Reaches o.1 r) ∧
      ∀ n r, o.1 = .fd n → o.2 ≠ .world r }

/-- The layers refuse exactly what round 2 says: no socket address, IPC key or watch; no
world file via a path; no other process via a pid. -/
def demo : Kernel DemoOp where
  effect := fun o => o.1.2
  via := fun o => o.1.1
  landlock := fun o => o.1.1 = .path → ∀ p, o.1.2 ≠ .world (.file p)
  seccomp := fun o => o.1.1 ≠ .sockAddr ∧ o.1.1 ≠ .sysv ∧ o.1.1 ≠ .watch ∧
    (o.1.1 = .pid → ∀ q, o.1.2 ≠ .world (.proc q))
  netns := fun _ => True
  creds := fun _ => True
  inherited := fun n => n = 0
  pepFd := fun n => n = 0
  childLabel := id

theorem demo_enforces : Enforces demo where
  reach := fun o r he => o.2.1 r he
  seccomp_no_sockaddr := fun _ hs => hs.1
  seccomp_no_sysv := fun _ hs => hs.2.1
  seccomp_no_watch := fun _ hs => hs.2.2.1
  landlock_path := fun _ p hl hv => hl hv p
  creds_pid := fun _ q hs _ hv => hs.2.2.2 hv q
  fd_world_inherited := fun o n hv he => absurd he (o.2.2 n _ hv)
  inherited_only_pep := fun _ h => h
  inherit := rfl

/-- Writing a message on the PEP channel (fd 0..2). -/
def pepWrite : DemoOp :=
  ⟨(.fd 1, .pep 7), by
    refine ⟨?_, ?_⟩
    · intro r hx; cases hx
    · intro n r _ hx; cases hx⟩

/-- RT37-1: `connect()` to the gateway's pathname socket. -/
def rt37Connect : DemoOp :=
  ⟨(.sockAddr, .world (.ipcPath 0)), by
    refine ⟨?_, ?_⟩
    · intro r hx; cases hx; exact Reaches.sock_path 0
    · intro n r hv; cases hv⟩

theorem witness_pep_reachable : Reach demo .confined [.confined] [.pep 7] := by
  refine Reach.act (K := demo) (l := .confined) pepWrite Reach.init (List.Mem.head _) ?_
  refine ⟨?_, ⟨?_, ?_, ?_, ?_⟩, trivial, trivial⟩ <;> intro hx <;> cases hx

theorem witness_unconfined_escapes :
    Reach demo .free [.free] [.world (.ipcPath 0)] ∧ External (.world (.ipcPath 0)) ∧
      ¬ ViaPep (.world (.ipcPath 0)) :=
  ⟨Reach.act (K := demo) (l := .free) rt37Connect Reach.init (List.Mem.head _) trivial,
    trivial, fun hx => hx⟩

theorem witness_rt37_refused : ¬ demo.permits .confined rt37Connect :=
  rt37_connect_not_permitted demo demo_enforces rt37Connect rfl

end OsBoundary
