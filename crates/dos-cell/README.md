# dos-cell

The smallest kernel that can delete things for an agent. The agent sits in a room with one
socket. The kernel behind the socket understands three commands (`list`, `delete`, `withdraw`)
and has one kind of state, an append-only log of signed commands.

Status: to ship as the second lock for irreversible effects (decision D-09); not yet wired
into Decision OS. Linux only.

## The rules, and where each one is proved

| Rule | Theorem in `formal/cell/Cell.lean` |
|---|---|
| A thing goes only if every holder signed for exactly that act | `gone_had_every_yes` |
| One holder can stop it; everybody else together cannot do it | `one_holder_blocks` |
| No owner on record, or `nobody`: never, whoever signs | `no_holder_no_deletion` |
| A yes works once, crashes included | `a_yes_works_once` |
| A yes can be taken back | `withdrawn_is_dead` |
| An approval does nothing outside its window: at or after its expiry, or more than TTL (1 h) before it. It is not dead before its window, only asleep, so `agree` refuses to sign one that expires more than TTL from now | `stale_does_nothing` |
| Copies on machines with different administrators: while one of them is honest, a thing some holder did not agree to is still there | `survives_all_but_one` |
| One machine is never enough against its own administrator | `one_machine_is_not_enough` |
| Whatever the cell deletes, `CoreV2` finds the ownership clear, every consent given and no hard rule against it | `Principles.cell_respects_core` |

They hold for every list of commands, so for every agent, and for one kernel per log (named
assumption A-ONE-KERNEL in `Cell.lean`, enforced by the lock below). A person cannot be
registered as a thing, one secret key cannot pose as two people (keys must be in the prime-order
subgroup and canonically written), and no command changes ownership, carries a reason or
overrides a no (`load` and `parse` in `src/lib.rs`).

**These are theorems about the Lean model.** Only `allowed` is proved on the code itself. What ties
the rest:

| Code | Tie to the model |
|---|---|
| `allowed` | **proved for all inputs on the compiled machine code** (`verif/cell-binary/prove.py`: symbolic execution, x86-64, the probe's copy of the function), and equal on a 1344-row table the Lean definition computes |
| `consented`, `load`, `parse` | tests (all 125 signer combinations for three holders, 2 million random edits), 16 of 16 mutants caught |
| `load`: a holder named twice for one thing; a key outside the prime-order subgroup (`A + T`) or not canonically written | `tests/setup.rs`, `tests/rv53_keys.rs` |
| `main.rs`: log, restart, deletion, socket | `room/test.sh`, and on Linux as an ordinary user: `tests/shell.rs` (directory checks, deletion through the checked handle, log repair after a failed write, slow clients; run 52448380257 at 509df84), `tests/rv53_shell.rs` (review rv53: a second cell on one log, a trailing-slash symlink ROOT, slow readers, a reconnect flood) and `tests/hardening.rs` (`agree`'s window, a log changed behind the cell, a live socket, a measured same-user flood). TESTED only; macOS not yet run |

Next: prove `consented`, `parse` and the bookkeeping of `main.rs` against `step` with Verus or
Aeneas in CI. `main.rs` touches the operating system, so part of it stays an assumption.

## Use

```
dos-cell keygen ~/me.key                              # on each person's own device; prints the public key
people:  ali <public key>                             # root's file, one person per line
titles:  report.pdf ali sara                          # root's file: everyone whose yes is needed
         contract.pdf nobody                          # never deleted
dos-cell init LOG
dos-cell serve CELL ROOT LOG PEOPLE TITLES SOCKET     # as its own user
room/room.sh SOCKET_DIR COMMAND                       # the agent, as another user
dos-cell agree ~/me.key CELL THING NUMBER EXPIRY      # each holder; prints a signature
delete THING NUMBER EXPIRY SIGNATURE...               # what the agent sends, holders in `list` order
```

`room/test.sh RELEASE_BINARY DEBUG_BINARY` runs the whole thing with a hostile agent. It needs
root and creates two users, so use a throwaway machine.

## What it does not do

- It trusts its own directories only as far as their owner. `serve` refuses to start unless ROOT
  and the socket's directory are owned by the cell's user, not writable by group or others, and
  not symlinks (the last part of the path is opened from its parent with `O_NOFOLLOW`, so a
  trailing slash does not help). It deletes through the handle of the ROOT it checked and
  `fsync`s that directory before it says `deleted`. It does not check the directories above
  them, or the people and titles files: keep those root-owned and unwritable for the agent (as
  `room/test.sh` does).
- One cell per log. `serve` takes an exclusive `flock` on the log before reading it and holds it
  until it ends; a second `serve` on the same log waits 2 s and then refuses to start. The lock
  is advisory: it stops a second cell, not root or the cell's own user writing to the file. So
  before every entry the cell checks that the log is exactly as long as it left it, and stops if
  not. It never cuts the log back over bytes it did not write.
- A failed log write is cut back to the last whole entry and the number stays unspent. If even
  that fails, the cell stops; a restart drops a half entry at the end. A failed `fsync` is taken
  as a failed write.
- The socket: a stale socket file is replaced; if a connect to it works, another cell serves
  there and this one refuses to start.
- Slow and many clients. Each client gets 2 s to send its line and 2 s to take the whole reply
  (one deadline for all of it), on its own thread; commands still run one at a time, in arrival
  order. Every new client gets a place: if its user (the peer uid, from `SO_PEERCRED`) already
  has 32, or all 128 are taken, a place is freed first, of that user or else of the user holding
  the most: its oldest client that has not sent a whole line yet, or if there is none, its
  oldest. What holds:
  - one user can only push out its own clients, or those of a user holding at least as many
    places. Holders who send `withdraw` from their own user id keep getting through however
    hard the agent's user floods (reasoned from the rule; not tested: CI has one user);
  - within one user it is a queue, not a guarantee. Once the user holds 32 places, each new
    connection of that user closes one of them: a client still sending its line can go at once,
    and a client that has sent its line goes only when all 32 have and it is the oldest. A
    client that writes its line together with the connect (as `room/` clients do) usually has it
    seen at accept, before anyone can push it out. A same-user flood of 96 clients that
    reconnect at once delays an honest `list` by the times `tests/hardening.rs` prints; a
    same-user flood cannot be stopped completely, only bounded like this;
  - on systems without `SO_PEERCRED` (not Linux) all clients count as one user.

- It checks who agreed, not whether the thing agreed to is good. A person can still be
  deceived or pressured into signing. `agree` shows the kernel's own words, never the agent's.
- `people` and `titles` are taken as true. Whoever is root on the machine can change them,
  so keep copies on machines with different administrators (run one cell on each, same CELL name).
- The room uses Linux namespaces (bubblewrap) and shares the host's kernel, so a kernel bug can
  open it. For a strong agent use a microVM with the socket over vsock. Not built or tested here.
- The room has no network, so a hosted model cannot think inside it. Run the model's harness
  outside and only its tools inside, or add a second socket to a relay that talks to the model
  provider and nothing else. That relay is then a second way out and needs its own rules.
- It deletes files. A database or cloud service needs an adapter that offers the same one act.
- Side channels, hardware and Ed25519 itself are assumptions.
