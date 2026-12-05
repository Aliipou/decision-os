//! The `verify` command line shared by `dos-audit` and `decision-os audit`.
//! `dos-audit verify <log> --key <pubkey-hex>... [--anchor-file <path>] [--anchor-url <url>]
//! [--log-id <id>] [--import-manifest <path>] [--python-compat] [--no-anchor]`
//!
//! Every trust root given (the file anchor, the external anchor, the import manifest) is
//! checked; the log must satisfy all of them. `--python-compat` accepts unsigned oracle
//! entries, so it is refused unless a trust root is supplied (E-A3, design/e10-audit.md).
//!
//! At least one trust root is required: `<log>.anchor` next to the log is used
//! automatically, and when it is missing and no other root is given the command fails
//! (a deleted anchor hides tail truncation). `--no-anchor` is the explicit opt-out: it
//! checks the chain and the signatures only.
//!
//! Exit 0: the log verifies. Exit 1: it does not (reason on stderr). Exit 2: usage.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::{
    AnchorConfig, AnchorUrl, Head, VerifyOptions, read_anchor_file, read_external_head,
    read_import_manifest, verify_file,
};
use dos_core::sign::VerifyingKey;
use dos_core::store::{KeyStore, StoreError};

struct Keys(Vec<(String, [u8; 32])>);

impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.0.iter().find(|(k, _)| k == kid).map(|(_, v)| *v))
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: dos-audit verify <log> --key <ed25519-public-key-hex>... [--anchor-file <path>] [--anchor-url <url> [--log-id <id>]] [--import-manifest <path>] [--python-compat] [--no-anchor]\n(a missing anchor fails; --no-anchor checks the chain and signatures only)"
    );
    ExitCode::from(2)
}

/// The external anchor from the flags and the environment (`DOS_AUDIT_*`), if any.
fn external_config(url: Option<String>, log_id: Option<String>) -> Result<AnchorConfig, String> {
    let env = |k: &str| std::env::var(k).ok();
    let allow = env("DOS_AUDIT_ANCHOR_ALLOW_REMOTE_HTTP").as_deref() == Some("1");
    match url {
        None if log_id.is_none() => AnchorConfig::from_env().map_err(|e| e.to_string()),
        None => Err("--log-id needs --anchor-url".to_string()),
        Some(u) => {
            let url = AnchorUrl::parse(&u, allow).map_err(|e| e.to_string())?;
            let base = AnchorConfig::from_vars(|k| match k {
                "DOS_AUDIT_ANCHOR_URL" | "DOS_AUDIT_LOG_ID" => None,
                other => env(other),
            })
            .map_err(|e| e.to_string())?;
            Ok(base.with_remote(url, log_id.or_else(|| env("DOS_AUDIT_LOG_ID"))))
        }
    }
}

/// Runs the `verify` command on `args` (the program name already removed).
pub fn run(mut args: impl Iterator<Item = String>) -> ExitCode {
    if args.next().as_deref() != Some("verify") {
        return usage();
    }
    let mut log: Option<PathBuf> = None;
    let mut anchor: Option<PathBuf> = None;
    let mut url: Option<String> = None;
    let mut log_id: Option<String> = None;
    let mut manifest: Option<PathBuf> = None;
    let mut keys = Keys(Vec::new());
    let mut compat = false;
    let mut no_anchor = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--anchor-file" => match args.next() {
                Some(p) => anchor = Some(PathBuf::from(p)),
                None => return usage(),
            },
            "--anchor-url" => match args.next() {
                Some(u) => url = Some(u),
                None => return usage(),
            },
            "--log-id" => match args.next() {
                Some(i) => log_id = Some(i),
                None => return usage(),
            },
            "--import-manifest" => match args.next() {
                Some(p) => manifest = Some(PathBuf::from(p)),
                None => return usage(),
            },
            "--key" => {
                let Some(hex) = args.next() else {
                    return usage();
                };
                match VerifyingKey::from_hex(&hex) {
                    Ok(k) => keys.0.push((k.kid().to_hex(), k.to_bytes())),
                    Err(e) => {
                        eprintln!("bad key: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--python-compat" => compat = true,
            "--no-anchor" => no_anchor = true,
            _ if log.is_none() && !a.starts_with("--") => log = Some(PathBuf::from(a)),
            _ => return usage(),
        }
    }
    let Some(log) = log else { return usage() };
    let cfg = match external_config(url, log_id) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("bad anchor configuration: {e}");
            return ExitCode::from(2);
        }
    };
    // `<log>.anchor` next to the log is used automatically; `--no-anchor` opts out.
    if anchor.is_none() && !no_anchor {
        let candidate = log_with_suffix(&log, ".anchor");
        if candidate.exists() {
            anchor = Some(candidate);
        }
    }
    // E-A3: compat mode accepts unsigned entries, so without a trust root a forged oracle
    // format log would pass. Refuse before reading the log.
    if compat && anchor.is_none() && manifest.is_none() && !cfg.has_external() {
        eprintln!(
            "refused: --python-compat accepts unsigned entries and needs a trust root: \
             --anchor-file, --anchor-url or --import-manifest (made by `decision-os audit migrate`)"
        );
        return ExitCode::from(2);
    }
    // Every trust root yields the head the log must contain.
    let mut heads: Vec<Result<Head, crate::VerifyError>> = Vec::new();
    if let Some(p) = &anchor {
        heads.push(read_anchor_file(p, &keys, 0).and_then(|h| {
            h.ok_or(crate::VerifyError {
                line: None,
                kind: crate::VerifyErrorKind::AnchorMissing,
            })
        }));
    }
    if cfg.has_external() {
        heads.push(read_external_head(&cfg, &keys, 0).and_then(|h| {
            h.ok_or(crate::VerifyError {
                line: None,
                kind: crate::VerifyErrorKind::AnchorMissing,
            })
        }));
    }
    if let Some(p) = &manifest {
        heads.push(read_import_manifest(p, &keys, 0));
    }
    if heads.is_empty() {
        // E10-RT1: a missing anchor is exactly what deleting `<log>.anchor` after truncating
        // the log looks like, so it is a failure unless the caller opted out explicitly.
        if !no_anchor {
            eprintln!(
                "FAIL no anchor: {} does not exist and no --anchor-file, --anchor-url or \
                 --import-manifest was given; a truncated log with its anchor deleted would \
                 pass. Pass --no-anchor to check the chain and signatures only.",
                log_with_suffix(&log, ".anchor").display()
            );
            return ExitCode::from(1);
        }
        eprintln!("warning: --no-anchor: tail truncation is not checked");
        let opts = VerifyOptions {
            keys: &keys,
            now_unix_ms: 0,
            python_compat: compat,
            anchor: None,
        };
        return report(verify_file(&log, &opts));
    }
    let mut last = None;
    for h in heads {
        let head = match h {
            Ok(h) => h,
            Err(e) => return report(Err(e)),
        };
        let opts = VerifyOptions {
            keys: &keys,
            now_unix_ms: 0,
            python_compat: compat,
            anchor: Some(head),
        };
        match verify_file(&log, &opts) {
            Ok(v) => last = Some(v),
            Err(e) => return report(Err(e)),
        }
    }
    match last {
        Some(v) => report(Ok(v)),
        None => ExitCode::from(1),
    }
}

fn log_with_suffix(log: &std::path::Path, suffix: &str) -> PathBuf {
    let mut s = log.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

fn report(result: Result<crate::Verified, crate::VerifyError>) -> ExitCode {
    match result {
        Ok(v) => {
            match v.head {
                Some(h) => println!("ok entries={} head={}:{}", v.entries, h.seq, h.entry_hash),
                None => println!("ok entries=0"),
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("FAIL {e}");
            ExitCode::from(1)
        }
    }
}
