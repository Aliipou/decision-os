"""Prove, for ALL inputs, that the COMPILED `dos_cell::allowed` computes `Cell.allowed` of
formal/cell/Cell.lean. The machine code is executed symbolically (angr) and the solver (z3) looks
for an input on which the two differ. Usage: prove.py PROBE_BINARY   (needs: pip install angr==10.0.10)

`spec` below is the Lean definition, clause by clause, over integers wide enough that `now + ttl`
cannot overflow (Lean's `Nat` has no overflow). Trusted: angr's model of x86-64, z3, `spec`."""
import logging, subprocess, sys

logging.disable(logging.WARNING)
import angr
from angr import claripy

path = sys.argv[1]
seq_at, exp_at, size = map(int, subprocess.check_output([path], text=True).split())
proj = angr.Project(path, auto_load_libs=False)
names = [s for s in proj.loader.main_object.symbols if s.is_function and "dos_cell" in s.name and "allowed" in s.name]
assert len(names) == 1, names

seq, exp, used, now, ttl = (claripy.BVS(n, 64) for n in ("seq", "exp", "used", "now", "ttl"))
yes, present = claripy.BVS("consented", 1), claripy.BVS("present", 1)
wide = lambda v: v.zero_extend(8)
spec = claripy.And(seq == used, claripy.ULT(now, exp), claripy.ULE(wide(exp), wide(now) + wide(ttl)),
                   yes == 1, present == 1)

ptr = 0x7000_0000
state = proj.factory.call_state(names[0].rebased_addr, ptr, used, now, ttl, yes.zero_extend(63), present.zero_extend(63),
                                add_options={angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS},
                                ret_addr=0xDEAD_0000)
state.memory.map_region(ptr, 4096, 7)
state.memory.store(ptr, claripy.BVS("rest", size * 8))
state.memory.store(ptr + seq_at, seq, endness="Iend_LE")
state.memory.store(ptr + exp_at, exp, endness="Iend_LE")
sm = proj.factory.simulation_manager(state)
sm.explore(find=0xDEAD_0000, num_find=1000)
assert sm.found and not sm.active and not sm.errored and not sm.deadended, sm

covered = claripy.Or(*[claripy.And(*s.solver.constraints) for s in sm.found])
bad = 0
for s in sm.found:
    al = s.regs.al
    s.solver.add(claripy.Or(claripy.And(al != 0, al != 1), (al == 1) != spec))
    if s.solver.satisfiable():
        bad += 1
        print("DIFFERS at", {n: s.solver.eval(v) for n, v in dict(seq=seq, exp=exp, used=used, now=now, ttl=ttl, consented=yes, present=present).items()})
full = claripy.Solver()
full.add(claripy.Not(covered))
assert not full.satisfiable(), "some input was not explored"
print(f"{len(sm.found)} paths, every input covered, {bad} differ")
sys.exit(bool(bad))
