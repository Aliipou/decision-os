# Reproduction (verif/methods-ef)

Pinned toolchain: rust-toolchain.toml (1.96.0). loom 0.7.3 and the new crates are in
Cargo.lock. Linux (as CI, .github/workflows/methods-ef.yml):

```bash
# failpoint crate + linearizability (threads) incl. checker self-tests
DOS_LIN_RUNS=60 cargo test -p dos-failpoint -p dos-lincheck --lib --test linearizability --locked -- --nocapture
# linearizability across processes with kills and restarts
DOS_LIN_PROC_ROUNDS=12 cargo test -p dos-lincheck --test lin_procs --locked
# crash / fault matrix (writes the table)
DOS_EF_MATRIX_OUT=/tmp/crash_matrix.md cargo test -p dos-lincheck --test crash_matrix --locked
# Loom (RUSTFLAGS replaces .cargo/config.toml's flags: repeat the fiat backend)
RUSTFLAGS='--cfg loom --cfg curve25519_dalek_backend="fiat"' cargo test -p dos-pep --test loom_pep --release --locked
# mutants: each must make its test fail (script exits 1 if one survives)
bash verif/methods-ef/run-mutants.sh m1 m2 m3 m4
# F-EF-1 reproducer (fails today, by design)
cargo test -p dos-lincheck --test pep_filesink_compat --locked -- --ignored
# one matrix row only: DOS_EF_ONLY=<substring of the failpoint spec>
```

Windows (how the evidence here was produced; PowerShell 5):

```powershell
$env:PATH = "C:\TDM-GCC-64\bin;C:\TDM-GCC-64\x86_64-w64-mingw32\bin;$env:PATH"
$env:CFLAGS = "-D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00"
$env:CARGO_TARGET_DIR = "D:\dos-target-shared\methodsef"; $env:CARGO_BUILD_JOBS = "1"
$env:CARGO_INCREMENTAL = "0"; $env:CARGO_PROFILE_DEV_DEBUG = "0"; $env:CARGO_PROFILE_TEST_DEBUG = "0"
$env:TEMP = "D:\dos-wt\ef-tmp"; $env:TMP = "D:\dos-wt\ef-tmp"
cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-lincheck --test linearizability '--' --nocapture   # exit 0
cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-lincheck --test lin_procs                          # exit 0
cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-lincheck --test crash_matrix                       # exit 0, 68 rows 0 failing
$env:RUSTFLAGS='--cfg loom --cfg curve25519_dalek_backend="fiat"'
cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-pep --test loom_pep --release                      # exit 0, 3 passed (93.75 s)
# mutants: git apply verif/methods-ef/mutants/<m>.patch; run its test; git apply -R <m>.patch
#   m1 crash_matrix (DOS_EF_ONLY=file.purge.after_delete): exit 1, 3 rows 3 failing
#   m2 linearizability sqlite_store_histories_are_linearizable: exit 101
#   m3 loom instance_mark_is_monotone: exit 101;  m4 loom recheck_at_the_raised_mark: exit 101
cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-lincheck --test pep_filesink_compat '--' --ignored # exit 101 (F-EF-1)
```

Regression of the touched crates (feature `failpoints` off and on): `cargo test -p
dos-failpoint`, `-p dos-store`, `-p dos-pep`, `-p dos-lincheck` (unifies `failpoints` into
dos-store / dos-audit); `cargo test -p dos-audit --features failpoints` exit 0. Exit codes:
evidence/final.txt. The failpoints are absent from a normal build of the stores (CI checks
`cargo tree -e normal`), and `dos_failpoint::hit` is inert without `debug_assertions`.
