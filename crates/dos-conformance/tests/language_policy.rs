//! Keeps `docs/LANGUAGE_POLICY.md` true.
//!
//! - Shipped code (`crates/*/src`) is Rust only, and starts or embeds no other interpreter.
//! - Any other source file outside `oracle/` needs a row in `assurance/language-exceptions.csv`.
//! - A row whose file is gone is an error too, so the list never overstates what is left.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const EXCEPTIONS: &str = "assurance/language-exceptions.csv";

/// Build output, tool folders, other checkouts, and the frozen reference.
const SKIP: [&str; 7] = [
    ".git",
    ".claude/worktrees",
    "target",
    "node_modules",
    ".venv",
    ".lake",
    "oracle",
];

/// Source files that need a reason. Rust, Lean, Rocq, TLA+, shell and page markup do not.
const OTHER: [&str; 18] = [
    "py", "pyi", "pyx", "go", "java", "kt", "cs", "c", "cc", "cpp", "cxx", "h", "hpp", "js", "mjs",
    "ts", "tsx", "rb",
];

const INTERPRETERS: [&str; 7] = ["python", "python3", "py", "node", "ruby", "perl", "java"];

const EMBEDDED: [&str; 5] = ["pyo3", "cpython", "rustpython", "jni", "j4rs"];

fn root() -> Result<PathBuf, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(Path::to_path_buf)
        .ok_or_else(|| "no workspace root".to_owned())
}

/// Every file below `dir`, as a path relative to the root with `/`. A link counts as a file.
fn walk(dir: &Path, rel: &str, out: &mut BTreeSet<String>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if SKIP.contains(&path.as_str()) || SKIP.contains(&name.as_str()) {
            continue;
        }
        let kind = entry.file_type().map_err(|e| format!("{path}: {e}"))?;
        if kind.is_dir() {
            walk(&entry.path(), &path, out)?;
        } else {
            out.insert(path);
        }
    }
    Ok(())
}

fn is_other(path: &str) -> bool {
    Path::new(path)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .is_some_and(|e| OTHER.contains(&e.as_str()))
}

/// `crates/<name>/src/...`
fn is_shipped(path: &str) -> bool {
    let mut parts = path.split('/');
    parts.next() == Some("crates") && parts.next().is_some() && parts.next() == Some("src")
}

fn parse_exceptions(text: &str) -> Result<BTreeSet<String>, String> {
    let mut rows = BTreeSet::new();
    for line in text.lines().skip(1) {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.splitn(3, ',').map(str::trim).collect();
        let [path, reason, plan] = fields.as_slice() else {
            return Err(format!("{EXCEPTIONS}: not three fields: {line}"));
        };
        if path.is_empty() || reason.is_empty() || plan.is_empty() {
            return Err(format!("{EXCEPTIONS}: empty field: {line}"));
        }
        if !rows.insert((*path).to_owned()) {
            return Err(format!("{EXCEPTIONS}: listed twice: {path}"));
        }
    }
    Ok(rows)
}

fn file_problems(files: &BTreeSet<String>, allowed: &BTreeSet<String>) -> Vec<String> {
    let mut bad = Vec::new();
    for f in files.iter().filter(|f| is_other(f)) {
        if is_shipped(f) {
            bad.push(format!("{f}: shipped code must be Rust"));
        } else if !allowed.contains(f) {
            bad.push(format!("{f}: not Rust, and no row in {EXCEPTIONS}"));
        }
    }
    for a in allowed.iter().filter(|a| !files.contains(*a)) {
        bad.push(format!("{a}: listed in {EXCEPTIONS}, but the file is gone"));
    }
    bad
}

fn source_problem(text: &str) -> Option<String> {
    INTERPRETERS
        .iter()
        .find(|i| {
            text.contains(&format!("Command::new(\"{i}\""))
                || text.contains(&format!("Command::new(\"{i}.exe\""))
        })
        .map(|i| format!("starts `{i}`"))
}

fn manifest_problem(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim_start)
        .find_map(|line| {
            EMBEDDED.iter().find(|d| {
                line.strip_prefix(**d)
                    .is_some_and(|rest| rest.starts_with([' ', '=', '.']))
            })
        })
        .map(|d| format!("depends on `{d}`"))
}

#[test]
fn only_rust_ships_and_every_other_file_has_a_reason() -> Result<(), String> {
    let root = root()?;
    let mut files = BTreeSet::new();
    walk(&root, "", &mut files)?;
    let text =
        fs::read_to_string(root.join(EXCEPTIONS)).map_err(|e| format!("{EXCEPTIONS}: {e}"))?;
    let mut bad = file_problems(&files, &parse_exceptions(&text)?);

    let mut sources = 0;
    let mut manifests = 0;
    for f in &files {
        let problem = if is_shipped(f) && f.ends_with(".rs") {
            sources += 1;
            source_problem(&read(&root, f)?)
        } else if f.starts_with("crates/") && f.ends_with("/Cargo.toml") {
            manifests += 1;
            manifest_problem(&read(&root, f)?)
        } else {
            None
        };
        if let Some(p) = problem {
            bad.push(format!("{f}: {p}"));
        }
    }
    // A check that looked at nothing must not pass.
    assert!(
        sources > 50 && manifests > 10,
        "only {sources} sources and {manifests} manifests found"
    );
    assert!(bad.is_empty(), "language policy:\n{}", bad.join("\n"));
    Ok(())
}

fn read(root: &Path, rel: &str) -> Result<String, String> {
    fs::read_to_string(root.join(rel)).map_err(|e| format!("{rel}: {e}"))
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// Each rule must be able to fail.
#[test]
fn planted_violations_are_caught() -> Result<(), String> {
    let none = BTreeSet::new();
    assert_eq!(file_problems(&set(&["crates/a/src/x.rs"]), &none).len(), 0);
    assert_eq!(file_problems(&set(&["scripts/x.py"]), &none).len(), 1);
    assert_eq!(file_problems(&set(&["scripts/X.PY"]), &none).len(), 1);
    assert_eq!(file_problems(&set(&["tools/main.go"]), &none).len(), 1);
    let listed = set(&["scripts/x.py"]);
    assert_eq!(file_problems(&listed, &listed).len(), 0);
    assert_eq!(file_problems(&none, &listed).len(), 1, "stale row");
    // A row does not excuse shipped code.
    let shipped = set(&["crates/a/src/x.py"]);
    assert_eq!(file_problems(&shipped, &shipped).len(), 1);

    assert!(source_problem("Command::new(\"python\")").is_some());
    assert!(source_problem("Command::new(\"node.exe\")").is_some());
    assert!(source_problem("Command::new(program)").is_none());
    assert!(manifest_problem("[dependencies]\npyo3 = \"0.2\"\n").is_some());
    assert!(manifest_problem("pyo3.workspace = true").is_some());
    assert!(manifest_problem("[dependencies]\nserde_json = \"1\"\n").is_none());

    assert_eq!(
        parse_exceptions("path,reason,plan\na.py,why,later\n")?.len(),
        1
    );
    assert!(parse_exceptions("path,reason,plan\na.py,why\n").is_err());
    assert!(parse_exceptions("path,reason,plan\na.py,,later\n").is_err());
    assert!(parse_exceptions("path,reason,plan\na.py,b,c\na.py,b,c\n").is_err());
    Ok(())
}
