//! `decision-os-confine-launch`: the OS boundary's trusted launcher, shipped with the
//! `decision-os` binary. `cargo install` of `dos-cli` puts it in the same directory, which is
//! where the boundary looks for it (design/os-boundary.md, "Agent mode and CLI"). It is
//! [`dos_exec::confine_launch`] and nothing else (the same code as dos-exec's
//! `dos-confine-launch`); safe Rust only.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    dos_exec::confine_launch::main_entry()
}
