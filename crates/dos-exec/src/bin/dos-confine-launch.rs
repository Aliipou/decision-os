//! `dos-confine-launch`: the trusted launcher of the OS boundary. All of it is
//! [`dos_exec::confine_launch`] (design/os-boundary.md); safe Rust only, no `unsafe`.
#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    dos_exec::confine_launch::main_entry()
}
