# dos-cell

The smallest kernel that can delete things for an agent. The agent sits in a room with one
socket. The kernel behind the socket understands three commands (`list`, `delete`, `withdraw`)
and has one kind of state, an append-only log of signed commands.

Status: a proposal, not wired into Decision OS. Linux only.

## The rules, and where each one is proved

| Rule | Theorem in `formal/cell/Cell.lean` |
|---|---|
| A thing goes only if every holder signed for exactly that act | `gone_had_every_yes` |
| One holder can stop it; everybody else together cannot do it | `one_holder_blocks` |
| No owner on record, or `nobody`: never, whoever signs | `no_holder_no_deletion` |
| A yes works once, crashes included | `a_yes_works_once` |
| A yes can be taken back | `withdrawn_is_dead` |
| An old or overlong approval does nothing | `stale_does_nothing` |
| Copies on machines with different administrators: while one of them is honest, a thing some holder did not agree to is still there | `survives_all_but_one` |
| One machine is never enough against its own administrator | `one_machine_is_not_enough` |
| Whatever the cell deletes, `CoreV2` finds the ownership clear, every consent given and no hard rule against it | `Principles.cell_respects_core` |

They hold for every list of commands, so for every agent. A person cannot be registered as a
thing, one key cannot pose as two people, and no command changes ownership, carries a reason or
overrides a no (`load` and `parse` in `src/lib.rs`).

**These are theorems about the Lean model.** Only `allowed` is proved on the code itself. What ties
the rest:

| Code | Tie to the model |
|---|---|
| `allowed` | **proved for all inputs on the compiled machine code** (`verif/cell-binary/prove.py`: symbolic execution, x86-64, the probe's copy of the function), and equal on a 1344-row table the Lean definition computes |
| `consented`, `load`, `parse` | tests (all 125 signer combinations for three holders, 2 million random edits), 16 of 16 mutants caught |
| `load`: a holder named twice for one thing | `tests/setup.rs` |
| `main.rs`: log, restart, deletion, socket | `room/test.sh`, and `tests/shell.rs` (Linux, ordinary user): directory checks, deletion through the checked handle, log repair after a failed write, slow clients. TESTED: 11 of 11 passed on Linux in workflow `dos-cell`, run 52448380257 (commit 509df84); failed 10 of 11 before the fix (run 52414705372). macOS not yet run |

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
  not symlinks, and it deletes through the handle of the ROOT it checked. It does not check the
  directories above them, or the log, people and titles files: keep those root-owned and
  unwritable for the agent (as `room/test.sh` does).
- A failed log write is cut back to the last whole entry and the number stays unspent. If even
  that fails, the cell stops; a restart drops a half entry at the end. A failed `fsync` is taken
  as a failed write.
- Slow clients: each client gets 2 s to send its line and 2 s to take the reply, on its own
  thread; commands still run one at a time. At most 32 clients are read at once and the rest are
  closed straight away, so a flood of clients can delay others by up to about 4 s, not stop them.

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
