//! `dos-audit verify <log> --key <pubkey-hex>... [--anchor-file <path>] [--anchor-url <url>]`
//! `[--import-manifest <path>] [--python-compat] [--no-anchor]`: see `dos_audit::cli`. A missing
//! anchor fails verification unless `--no-anchor` is given.
//!
//! Exit 0: the log verifies. Exit 1: it does not (reason on stderr). Exit 2: usage.

fn main() -> std::process::ExitCode {
    dos_audit::cli::run(std::env::args().skip(1))
}
