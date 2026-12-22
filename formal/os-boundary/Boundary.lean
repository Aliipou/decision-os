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

Round 3 (RT37b-1): `inherited_only_pep` is no longer needed as a hypothesis.
  * `close_step_inherited_only_pep`, `inherited_only_pep_by_construction`: the launcher's close
    of every fd >= 3 in the child, after the fork, leaves only PEP descriptors, from any table
    the fork copies (no assumption on the gateway's other threads);
  * `EnforcesR3`, `EnforcesR3.toEnforces`, `confined_external_effects_via_pep_r3`: the main
    result with the close step in place of that hypothesis;
  * `snapshot_check_passes_yet_rt37b_inherits`, `snapshot_spawn_refutes_inherited_only_pep`:
    the round-2 snapshot check passes on the RT37b-1 race, yet the snapshot-only spawn
    inherits fd 6, so round 2's `Enforces` is false of it (counterexample);
  * `rt37b_race_closed`, `demoR3_enforces`, `witness_r3_pep_inherited`,
    `witness_r3_pep_reachable`: the race is closed, and the round-3 hypotheses are
    satisfiable with the PEP channel still working.

Not modelled: kernel bugs, side channels, denial of service, the gateway's own correctness,
and the refinement from the Rust code to this model: the hypotheses are tested against the
code (crates/dos-exec/tests/os_boundary_*.rs, rt37*_*.rs, confine_launch.rs), not proved.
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

/-! ## Round 3: descriptors are closed in the child, after the fork (RT37b-1)

Round 2 took `inherited_only_pep` as a hypothesis, justified by a check of the gateway's
descriptor table before the fork. RT37b-1 showed the check is a snapshot: another gateway
thread can open a descriptor without close-on-exec after the check and before the fork, and
the tool inherits it. Round 3 adds the step the code now has: the trusted launcher, which the
child execs first, closes every descriptor >= 3 before it execs the tool. The property then
holds for every table the fork may copy, so it is a theorem, not a hypothesis. -/

/-- The gateway's descriptor table at one instant: which numbers are open, and which carry
close-on-exec. -/
structure FdTable where
  isOpen : Nat → Prop
  cloexec : Nat → Prop

/-- The PEP channel: the pipes the spawn installs at fds 0, 1 and 2. -/
def PepFd (n : Nat) : Prop := n < 3

/-- Round 3: what the tool inherits from the table `t` the fork copied (whatever other
threads did before the fork): an fd survives the launcher's close step only below 3, and
exec only without close-on-exec. -/
def inheritedClosed (t : FdTable) (n : Nat) : Prop := t.isOpen n ∧ ¬ t.cloexec n ∧ n < 3

/-- Round 2: what the tool inherits from the table the fork copied, with no step in the
child: every open descriptor without close-on-exec. -/
def inheritedSnapshot (t : FdTable) (n : Nat) : Prop := t.isOpen n ∧ ¬ t.cloexec n

/-- Round 2's check, on the table at the time of the check. -/
def snapshotCheck (t : FdTable) : Prop := ∀ n, 3 ≤ n → t.isOpen n → t.cloexec n

/-- With the close step, only PEP descriptors are inherited, from ANY table the fork copies:
no assumption on the gateway's other threads. -/
theorem close_step_inherited_only_pep (t : FdTable) : ∀ n, inheritedClosed t n → PepFd n :=
  fun _ h => h.2.2

/-- Round 3 hypotheses: round 2 without `inherited_only_pep`, plus the spawn's shape: the
inherited descriptors are those of the close step on some fork table, and fds 0-2 are the
PEP channel. -/
structure EnforcesR3 {Op : Type} (K : Kernel Op) : Prop where
  reach : ∀ op r, K.effect op = .world r → Reaches (K.via op) r
  seccomp_no_sockaddr : ∀ op, K.seccomp op → K.via op ≠ .sockAddr
  seccomp_no_sysv : ∀ op, K.seccomp op → K.via op ≠ .sysv
  seccomp_no_watch : ∀ op, K.seccomp op → K.via op ≠ .watch
  landlock_path : ∀ op p, K.landlock op → K.via op = .path → K.effect op ≠ .world (.file p)
  creds_pid : ∀ op q, K.seccomp op → K.creds op → K.via op = .pid →
    K.effect op ≠ .world (.proc q)
  fd_world_inherited : ∀ op n, K.via op = .fd n → K.effect op = .world (.inheritedFd n) →
    K.inherited n ∧ ¬ K.pepFd n
  spawn_closes : ∃ t : FdTable, ∀ n, K.inherited n → inheritedClosed t n
  pep_low : ∀ n, PepFd n → K.pepFd n
  inherit : K.childLabel .confined = .confined

/-- `inherited_only_pep` by construction from the close step. -/
theorem inherited_only_pep_by_construction {Op : Type} (K : Kernel Op) (h : EnforcesR3 K) :
    ∀ n, K.inherited n → K.pepFd n := by
  intro n hn
  obtain ⟨t, ht⟩ := h.spawn_closes
  exact h.pep_low n (close_step_inherited_only_pep t n (ht n hn))

theorem EnforcesR3.toEnforces {Op : Type} {K : Kernel Op} (h : EnforcesR3 K) : Enforces K where
  reach := h.reach
  seccomp_no_sockaddr := h.seccomp_no_sockaddr
  seccomp_no_sysv := h.seccomp_no_sysv
  seccomp_no_watch := h.seccomp_no_watch
  landlock_path := h.landlock_path
  creds_pid := h.creds_pid
  fd_world_inherited := h.fd_world_inherited
  inherited_only_pep := inherited_only_pep_by_construction K h
  inherit := h.inherit

/-- The main result under round 3: on every reachable trace, every external effect was
issued via the PEP channel, with `inherited_only_pep` proved rather than assumed. -/
theorem confined_external_effects_via_pep_r3 {Op : Type} (K : Kernel Op) (h : EnforcesR3 K)
    {ps : List Label} {es : List Effect} (hr : Reach K .confined ps es) :
    ∀ e, e ∈ es → External e → ViaPep e :=
  confined_external_effects_via_pep K h.toEnforces hr

/-- RT37b-1: the table at the check (only the PEP pipes open) and at the fork (another thread
has opened fd 6 without close-on-exec in between). -/
def rt37bAtCheck : FdTable := { isOpen := fun n => n < 3, cloexec := fun _ => False }
def rt37bAtFork : FdTable := { isOpen := fun n => n < 3 ∨ n = 6, cloexec := fun _ => False }

/-- Counterexample to the round-2 justification: the snapshot check passes, yet the
snapshot-only spawn hands fd 6, which is not a PEP descriptor, to the tool. -/
theorem snapshot_check_passes_yet_rt37b_inherits :
    snapshotCheck rt37bAtCheck ∧ inheritedSnapshot rt37bAtFork 6 ∧ ¬ PepFd 6 := by
  refine ⟨?_, ⟨Or.inr rfl, fun hx => hx⟩, ?_⟩
  · intro n h3 ho
    exact absurd ho (Nat.not_lt.mpr h3)
  · intro hx
    exact absurd (show 6 < 3 from hx) (by decide)

/-- The round-2 kernel under RT37b-1 (the demo layers, the snapshot-only spawn): its
`inherited_only_pep` is false, so round 2's `Enforces` does not hold of the real spawn. -/
def snapshotRace : Kernel DemoOp :=
  { demo with inherited := inheritedSnapshot rt37bAtFork, pepFd := PepFd }

theorem snapshot_spawn_refutes_inherited_only_pep :
    ¬ (∀ n, snapshotRace.inherited n → snapshotRace.pepFd n) ∧ ¬ Enforces snapshotRace := by
  have hbad : ¬ (∀ n, snapshotRace.inherited n → snapshotRace.pepFd n) := fun hall =>
    snapshot_check_passes_yet_rt37b_inherits.2.2
      (hall 6 snapshot_check_passes_yet_rt37b_inherits.2.1)
  exact ⟨hbad, fun he => hbad he.inherited_only_pep⟩

/-- The same race with the close step: fd 6 is not inherited. -/
theorem rt37b_race_closed : ¬ inheritedClosed rt37bAtFork 6 :=
  fun h => absurd (show 6 < 3 from h.2.2) (by decide)

/-- Non-vacuity of round 3: the demo layers with the close-step spawn on the race table. -/
def demoR3 : Kernel DemoOp :=
  { demo with inherited := inheritedClosed rt37bAtFork, pepFd := PepFd }

theorem demoR3_enforces : EnforcesR3 demoR3 where
  reach := fun o r he => o.2.1 r he
  seccomp_no_sockaddr := fun _ hs => hs.1
  seccomp_no_sysv := fun _ hs => hs.2.1
  seccomp_no_watch := fun _ hs => hs.2.2.1
  landlock_path := fun _ p hl hv => hl hv p
  creds_pid := fun _ q hs _ hv => hs.2.2.2 hv q
  fd_world_inherited := fun o n hv he => absurd he (o.2.2 n _ hv)
  spawn_closes := ⟨rt37bAtFork, fun _ h => h⟩
  pep_low := fun _ h => h
  inherit := rfl

/-- A PEP descriptor is still inherited under the close step (the channel is not closed). -/
theorem witness_r3_pep_inherited : demoR3.inherited 1 :=
  ⟨Or.inl (by decide), fun hx => hx, by decide⟩

theorem witness_r3_pep_reachable : Reach demoR3 .confined [.confined] [.pep 7] := by
  refine Reach.act (K := demoR3) (l := .confined) pepWrite Reach.init (List.Mem.head _) ?_
  refine ⟨?_, ⟨?_, ?_, ?_, ?_⟩, trivial, trivial⟩ <;> intro hx <;> cases hx

end OsBoundary
