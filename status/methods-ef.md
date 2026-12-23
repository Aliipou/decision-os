# Status: verif/methods-ef (DOS-P01/A05, DOS-P02/A06, DOS-P03)

Branch verif/methods-ef off origin/fix/pep-durable-clock a88da63. Deliverables in
verif/methods-ef/: findings.md, crash_matrix.md, linearizability_report.md, reproduction.md,
status.json, evidence/, mutants/, run-mutants.sh. CI: .github/workflows/methods-ef.yml.

Added: crates/dos-failpoint (test-only failpoints), crates/dos-lincheck (WGL linearizability
checker, history recorder, store doubles, workloads, crash matrix), crates/dos-pep/tests/
loom_pep.rs. Changed: dos-store and dos-audit gain a `failpoints` feature (off by default) and
named fail points; dos-pep's instance-mark atomic is loom's under `--cfg loom` only;
workspace check-cfg lists `cfg(loom)`.

Done (Windows, local): linearizability all green (threads + processes with kills), checker
self-tests reject both broken doubles, Loom 3/3, crash matrix 68/68, mutants m1-m4 all killed.
Open: F-EF-1 (ESCALATION.md); Linux/macOS evidence comes from the first CI run; power-loss
simulation (LazyFS) not done; red-team and verifier review not done.
