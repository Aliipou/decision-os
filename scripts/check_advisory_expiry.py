#!/usr/bin/env python3
"""Advisory exceptions must not outlive their date, and the reason they are safe
must stay true. Called by scripts/check-advisory-expiry.sh. Fails closed: any
file it cannot parse, or any construct it does not understand, is an error.

Rules
  E. Every ignore in a deny.toml (outside oracle/) is { id = "RUSTSEC-...", reason = "..." }
     whose reason holds exactly one "EXPIRES YYYY-MM-DD" (a real date). It fails on
     and after that date.
  A. Every advisory that cargo audit ignores (--ignore ID, --ignore=ID, any RUSTSEC id
     in a workflow step, ignore lists of any audit.toml) is ignored in the root
     deny.toml too, so it carries a valid, unexpired EXPIRES. Exception: run steps
     that audit a lockfile under oracle/ (and workflow files under oracle/), which
     follow the oracle's own frozen policy (oracle/**/deny.toml).
  While RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend) is ignored:
  F. Every cargo config (.cargo/config.toml anywhere) parses. The root one has
     build.rustflags with the real flag --cfg curve25519_dalek_backend="fiat"; every
     rustflags entry in any cargo config carries it too and no other backend value.
     No legacy .cargo/config, no rustc wrappers, no RUSTFLAGS in [env].
  S. Nowhere in the repo (except target/, .git/, docs and this guard) does "avx512" or
     "avx10" appear, any target-cpu is one of ALLOWED_CPUS, and no target-feature
     names an avx512/avx10 feature.
  N. Every workflow parses. A job that mentions nightly anywhere (outside YAML
     comments) has, for every step, an effective RUSTFLAGS (step env, else job env,
     else workflow env) holding the fiat cfg, and every run line in it that touches
     RUSTFLAGS holds the fiat cfg. In every job, any RUSTFLAGS-like env var holds it.
     No rust-toolchain file selects nightly.

Usage: check_advisory_expiry.py ROOT [today as YYYY-MM-DD]
"""
from __future__ import annotations

import datetime as _dt
import os
import posixpath
import re
import sys
import tomllib

ADVISORY = "RUSTSEC-2026-0620"
FIAT = 'curve25519_dalek_backend="fiat"'
ALLOWED_CPUS = {"none", "generic", "x86-64", "x86-64-v2", "x86-64-v3"}
SKIP_DIRS = {".git", "target"}
DOC_EXT = {".md", ".markdown", ".rst", ".adoc"}
GUARD_FILES = {
    "scripts/check-advisory-expiry.sh",
    "scripts/check_advisory_expiry.py",
    "scripts/test-advisory-guard-mutants.sh",
}
RUSTSEC_RE = re.compile(r"RUSTSEC-\d{4}-\d{4}")
AUDIT_IGNORE_RE = re.compile(r"--ignore(?:\s*=\s*|\s+)[\"']?(RUSTSEC-\d{4}-\d{4})")
RUSTFLAGS_VARS_RE = re.compile(
    r"^(RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_RUSTFLAGS|CARGO_TARGET_[A-Z0-9_]+_RUSTFLAGS)$"
)
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")

errors: list[str] = []


def err(msg: str) -> None:
    errors.append(msg)


# ---------------------------------------------------------------- files


def walk(root: str) -> list[str]:
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            rel = os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/")
            out.append(rel)
    return out


def read_text(root: str, rel: str) -> str | None:
    with open(os.path.join(root, rel), "rb") as fh:
        data = fh.read()
    if b"\0" in data:
        return None  # binary: cannot carry flags or workflow text
    return data.decode("utf-8", errors="replace")


def load_toml(root: str, rel: str):
    try:
        with open(os.path.join(root, rel), "rb") as fh:
            return tomllib.load(fh)
    except Exception as e:  # noqa: BLE001 - fail closed on any parse doubt
        err(f"{rel}: cannot parse as TOML ({e})")
        return None


def under_oracle(rel: str) -> bool:
    return rel == "oracle" or rel.startswith("oracle/")


# ---------------------------------------------------------------- YAML subset


class YamlError(Exception):
    pass


def _strip_comment(s: str) -> str:
    """Drop a trailing YAML comment from a plain/flow line, respecting quotes."""
    q = None
    for i, c in enumerate(s):
        if q:
            if c == q:
                q = None
        elif c in "\"'" and (i == 0 or s[i - 1] in " \t[{,:"):
            q = c
        elif c == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    if q:
        raise YamlError(f"unterminated quote in: {s}")
    return s.rstrip()


def _scalar(v: str, where: str):
    v = v.strip()
    if v == "":
        return None
    if v[0] in "&*!%@`" or v.startswith("<<"):
        raise YamlError(f"unsupported YAML construct at {where}: {v}")
    if v[0] == '"':
        if len(v) < 2 or not v.endswith('"'):
            raise YamlError(f"unsupported double-quoted scalar at {where}: {v}")
        body = v[1:-1]
        out, i = [], 0
        while i < len(body):
            c = body[i]
            if c == "\\":
                if i + 1 >= len(body):
                    raise YamlError(f"bad escape at {where}")
                n = body[i + 1]
                out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\", "/": "/", " ": " "}.get(n))
                if out[-1] is None:
                    raise YamlError(f"unsupported escape \\{n} at {where}")
                i += 2
            elif c == '"':
                raise YamlError(f"unescaped quote at {where}: {v}")
            else:
                out.append(c)
                i += 1
        return "".join(out)
    if v[0] == "'":
        if len(v) < 2 or not v.endswith("'"):
            raise YamlError(f"unsupported single-quoted scalar at {where}: {v}")
        body = v[1:-1]
        if re.search(r"(?<!')'(?!')", body.replace("''", "")):
            raise YamlError(f"bad single-quoted scalar at {where}: {v}")
        return body.replace("''", "'")
    if v[0] in "[{":
        depth, q = 0, None
        for c in v:
            if q:
                if c == q:
                    q = None
            elif c in "\"'":
                q = c
            elif c in "[{":
                depth += 1
            elif c in "]}":
                depth -= 1
        if depth != 0 or v[-1] not in "]}":
            raise YamlError(f"unsupported flow collection at {where}: {v}")
        return FlowText(v)
    return v


class FlowText(str):
    """A flow collection kept as raw text (scanned, never interpreted)."""


KEY_RE = re.compile(r"""^(?P<key>"[^"]*"|'[^']*'|[^\s#'"\[\]{},&*!|>%@`-][^#]*?|-[^\s#][^#]*?)\s*:(?:\s+(?P<val>.*))?$""")


class Lines:
    def __init__(self, text: str, name: str):
        self.name = name
        self.raw = text.splitlines()
        for n, line in enumerate(self.raw, 1):
            lead = line[: len(line) - len(line.lstrip(" \t"))]
            if "\t" in lead:
                raise YamlError(f"{name}:{n}: tab in indentation")

    def next_content(self, i: int) -> int:
        """Index of the next line that is not blank or a whole-line comment."""
        while i < len(self.raw):
            s = self.raw[i].strip()
            if s and not s.startswith("#"):
                return i
            i += 1
        return i

    def indent(self, i: int) -> int:
        line = self.raw[i]
        return len(line) - len(line.lstrip(" "))


def parse_yaml(text: str, name: str):
    L = Lines(text, name)
    i = L.next_content(0)
    if i < len(L.raw) and L.raw[i].strip() == "---":
        i = L.next_content(i + 1)
    if i >= len(L.raw):
        raise YamlError(f"{name}: empty document")
    val, i = _block(L, i, L.indent(i), None)
    i = L.next_content(i)
    if i < len(L.raw):
        raise YamlError(f"{name}:{i + 1}: unexpected content (bad indentation?): {L.raw[i].strip()}")
    return val


def _block(L: Lines, i: int, ind: int, first: str | None):
    """Parse a block node at indent `ind`. `first` overrides the text of line i
    (used for the inline mapping after '- ')."""
    text = first if first is not None else L.raw[i][ind:]
    if text == "-" or text.startswith("- "):
        return _seq(L, i, ind)
    return _map(L, i, ind, first)


def _block_scalar(L: Lines, i: int, parent_ind: int, header: str, where: str):
    if not re.fullmatch(r"[|>][+-]?", header):
        raise YamlError(f"{where}: unsupported block scalar header {header}")
    j, body = i + 1, []
    content_ind = None
    while j < len(L.raw):
        line = L.raw[j]
        if line.strip() == "":
            body.append("")
            j += 1
            continue
        ind = L.indent(j)
        if ind <= parent_ind:
            break
        if content_ind is None:
            content_ind = ind
        if ind < content_ind:
            raise YamlError(f"{L.name}:{j + 1}: block scalar line less indented than its first line")
        body.append(line[content_ind:])
        j += 1
    while body and body[-1] == "":
        body.pop()
    return "\n".join(body) + "\n", j


def _plain_continuation(L: Lines, i: int, ind: int, val: str):
    """Fold a multi-line plain scalar; continuation lines are more indented."""
    j = i + 1
    while True:
        k = L.next_content(j)
        if k >= len(L.raw) or L.indent(k) <= ind:
            return val, j
        s = _strip_comment(L.raw[k].strip())
        if KEY_RE.match(s) or s.startswith("- "):
            raise YamlError(f"{L.name}:{k + 1}: unexpected nested content after a scalar")
        val = f"{val} {s}"
        j = k + 1


def _value(L: Lines, i: int, ind: int, rest: str | None, where: str):
    """Value of a mapping entry/sequence item whose text after ':' or '- ' is rest."""
    if rest is None or _strip_comment(rest) == "":
        k = L.next_content(i + 1)
        if k < len(L.raw):
            kind = L.indent(k)
            s = L.raw[k].strip()
            if kind > ind:
                return _block(L, k, kind, None)
            if kind == ind and (s == "-" or s.startswith("- ")) and where.endswith(":map"):
                return _seq(L, k, ind)
        return None, i + 1
    r = rest.strip()
    if r[0] in "|>":
        return _block_scalar(L, i, ind, _strip_comment(r), where)
    v = _scalar(_strip_comment(r), f"{L.name}:{i + 1}")
    if isinstance(v, str) and not isinstance(v, FlowText) and r[0] not in "\"'":
        return _plain_continuation(L, i, ind, v)
    return v, i + 1


def _map(L: Lines, i: int, ind: int, first: str | None):
    out: dict = {}
    first_line = True
    while True:
        if not first_line:
            i = L.next_content(i)
            if i >= len(L.raw) or L.indent(i) < ind:
                return out, i
            if L.indent(i) > ind:
                raise YamlError(f"{L.name}:{i + 1}: bad indentation: {L.raw[i].strip()}")
            text = L.raw[i][ind:]
        else:
            text = first if first is not None else L.raw[i][ind:]
        first_line = False
        if text == "-" or text.startswith("- "):
            return out, i  # a sequence at the same indent belongs to the parent
        m = KEY_RE.match(_strip_comment(text) if not re.search(r":\s+[|>]", text) else text)
        if not m:
            raise YamlError(f"{L.name}:{i + 1}: not a 'key: value' line: {text.strip()}")
        key = _scalar(m.group("key"), f"{L.name}:{i + 1}")
        if not isinstance(key, str) or isinstance(key, FlowText) or key.startswith("<<"):
            raise YamlError(f"{L.name}:{i + 1}: unsupported key {m.group('key')}")
        if key in out:
            raise YamlError(f"{L.name}:{i + 1}: duplicate key {key}")
        val, i = _value(L, i, ind, m.group("val"), f"{L.name}:{i + 1}:map")
        out[key] = val


def _seq(L: Lines, i: int, ind: int):
    out = []
    while True:
        i = L.next_content(i)
        if i >= len(L.raw) or L.indent(i) < ind:
            return out, i
        if L.indent(i) > ind:
            raise YamlError(f"{L.name}:{i + 1}: bad indentation in a list")
        text = L.raw[i][ind:]
        if not (text == "-" or text.startswith("- ")):
            return out, i
        rest = text[1:]
        stripped = rest.lstrip(" ")
        if stripped == "" or stripped.startswith("#"):
            val, i = _value(L, i, ind, None, f"{L.name}:{i + 1}:seq")
        elif (KEY_RE.match(_strip_comment(stripped)) or re.match(r"^[^\s\"'].*?:\s+[|>]", stripped)) and stripped[0] not in "\"'[{":
            sub = ind + 1 + (len(rest) - len(stripped))
            val, i = _map(L, i, sub, stripped)
        elif stripped.startswith("- "):
            raise YamlError(f"{L.name}:{i + 1}: nested inline list not supported")
        else:
            val, i = _value(L, i, ind, stripped, f"{L.name}:{i + 1}:seq")
        out.append(val)


def texts(node) -> list[str]:
    """Every key and scalar in a YAML node, comments excluded."""
    if isinstance(node, dict):
        out = []
        for k, v in node.items():
            out.append(str(k))
            out.extend(texts(v))
        return out
    if isinstance(node, list):
        return [t for x in node for t in texts(x)]
    return [] if node is None else [str(node)]


# ---------------------------------------------------------------- rustflags


def has_fiat(tokens: list[str], where: str) -> bool:
    """tokens: a rustflags list. True iff the real fiat cfg is there and no other
    backend value is."""
    ok = False
    for n, t in enumerate(tokens):
        val = None
        if t == "--cfg" and n + 1 < len(tokens):
            val = tokens[n + 1]
        elif t.startswith("--cfg="):
            val = t[len("--cfg="):]
        if val is None or not val.startswith("curve25519_dalek_backend"):
            continue
        if val == FIAT:
            ok = True
        else:
            err(f"{where}: other curve25519 backend selected: {val}")
            return False
    return ok


def flags_tokens(v, where: str) -> list[str] | None:
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return list(v)
    if isinstance(v, str):
        return v.split()
    err(f"{where}: rustflags is neither a string nor a list of strings")
    return None


def env_flags_have_fiat(value, where: str) -> bool:
    if not isinstance(value, str) or isinstance(value, FlowText):
        return False
    if "\x1f" in value:
        return has_fiat(value.split("\x1f"), where)
    return has_fiat(value.split(), where)


# ---------------------------------------------------------------- rules


def deny_ignores(root: str, rel: str, today: _dt.date, strict: bool) -> set[str]:
    data = load_toml(root, rel)
    if data is None:
        return set()
    adv = data.get("advisories", {})
    if not isinstance(adv, dict):
        err(f"{rel}: [advisories] is not a table")
        return set()
    ign = adv.get("ignore", [])
    if not isinstance(ign, list):
        err(f"{rel}: advisories.ignore is not a list")
        return set()
    ids = set()
    for e in ign:
        if isinstance(e, str):
            if strict:
                err(f"{rel}: ignore {e!r} has no reason / EXPIRES (use {{ id, reason }})")
            if RUSTSEC_RE.fullmatch(e):
                ids.add(e)
            elif strict:
                err(f"{rel}: ignore {e!r} is not a RUSTSEC id")
            continue
        if not isinstance(e, dict):
            err(f"{rel}: unsupported ignore entry {e!r}")
            continue
        aid = e.get("id")
        if not isinstance(aid, str) or not RUSTSEC_RE.fullmatch(aid):
            err(f"{rel}: ignore entry without a RUSTSEC id (crate-wide ignores are not allowed): {e!r}")
            continue
        ids.add(aid)
        if not strict:
            continue
        if set(e) != {"id", "reason"}:
            err(f"{rel}: {aid}: only 'id' and 'reason' are allowed, got {sorted(e)}")
        reason = e.get("reason")
        if not isinstance(reason, str):
            err(f"{rel}: {aid} has no reason")
            continue
        marks = re.findall(r"(?i)expires", reason)
        if len(marks) != 1:
            err(f"{rel}: {aid}: reason must hold exactly one 'EXPIRES YYYY-MM-DD', found {len(marks)}")
            continue
        m = re.search(r"EXPIRES (\S+)", reason)
        if not m or not DATE_RE.fullmatch(m.group(1).rstrip(".,;)")):
            err(f"{rel}: {aid}: 'EXPIRES' is not followed by a YYYY-MM-DD date")
            continue
        try:
            d = _dt.date.fromisoformat(m.group(1).rstrip(".,;)"))
        except ValueError:
            err(f"{rel}: {aid}: EXPIRES {m.group(1)} is not a real date")
            continue
        if d <= today:
            err(f"{rel}: {aid} expired on {d} (today {today})")
    return ids


def check_cargo_configs(root: str, files: list[str]) -> None:
    configs = [f for f in files if re.search(r"(^|/)\.cargo/config(\.toml)?$", f)]
    for f in configs:
        if f.endswith("/config") or f == ".cargo/config":
            err(f"{f}: legacy cargo config without .toml is not allowed (precedence is ambiguous)")
            continue
        data = load_toml(root, f)
        if data is None:
            continue
        build = data.get("build", {})
        if not isinstance(build, dict):
            err(f"{f}: [build] is not a table")
            build = {}
        for k in ("rustc", "rustc-wrapper", "rustc-workspace-wrapper"):
            if k in build:
                err(f"{f}: build.{k} can inject compiler flags; not allowed while {ADVISORY} is ignored")
        env = data.get("env", {})
        if isinstance(env, dict):
            for k in env:
                if RUSTFLAGS_VARS_RE.match(k):
                    err(f"{f}: [env] sets {k}; not allowed while {ADVISORY} is ignored")
        entries = []
        if "rustflags" in build:
            entries.append(("build.rustflags", build["rustflags"]))
        tgt = data.get("target", {})
        if not isinstance(tgt, dict):
            err(f"{f}: [target] is not a table")
            tgt = {}
        for t, tv in tgt.items():
            if isinstance(tv, dict) and "rustflags" in tv:
                entries.append((f"target.{t}.rustflags", tv["rustflags"]))
        prof = data.get("profile", {})
        if isinstance(prof, dict):
            for p, pv in prof.items():
                if isinstance(pv, dict) and "rustflags" in pv:
                    entries.append((f"profile.{p}.rustflags", pv["rustflags"]))
        for name, v in entries:
            toks = flags_tokens(v, f"{f}: {name}")
            if toks is not None and not has_fiat(toks, f"{f}: {name}"):
                err(f"{f}: {name} lacks {FIAT} (it would replace or bypass the root flag)")
        if f == ".cargo/config.toml":
            if "rustflags" not in build:
                err(f"{f}: build.rustflags with --cfg {FIAT} is missing")
    if ".cargo/config.toml" not in configs:
        err(".cargo/config.toml is missing: the fiat backend is not selected")


def scan_flags(root: str, files: list[str]) -> None:
    cpu_re = re.compile(r"(?i)target[-_]cpu")
    cpu_val_re = re.compile(r"(?i)target[-_]cpu\s*=\s*[\"']?([A-Za-z0-9_.$\-{}()]*)")
    feat_re = re.compile(r"(?i)target[-_]feature\s*=?\s*[\"']?([^\s\"']*)")
    for f in files:
        if f in GUARD_FILES or os.path.splitext(f)[1].lower() in DOC_EXT:
            continue
        text = read_text(root, f)
        if text is None:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            low = line.lower()
            if "avx512" in low or "avx10" in low:
                err(f"{f}:{n}: mentions avx512/avx10 while {ADVISORY} is ignored: {line.strip()[:160]}")
            for m in cpu_re.finditer(line):
                v = cpu_val_re.match(line, m.start())
                cpu = v.group(1) if v else ""
                if cpu not in ALLOWED_CPUS:
                    err(f"{f}:{n}: target-cpu {cpu or '(unparsed)'} is not one of {sorted(ALLOWED_CPUS)}: {line.strip()[:160]}")
            for m in feat_re.finditer(line):
                for feat in re.split(r"[,\s]+", m.group(1)):
                    if re.search(r"(?i)avx512|avx10", feat) and not feat.startswith("-"):
                        err(f"{f}:{n}: target-feature enables {feat}")


def check_toolchain_files(root: str, files: list[str]) -> None:
    for f in files:
        if re.search(r"(^|/)rust-toolchain(\.toml)?$", f):
            text = read_text(root, f) or ""
            if "nightly" in text.lower():
                err(f"{f}: selects a nightly toolchain while {ADVISORY} is ignored")


def check_workflows(root: str, files: list[str], root_ids: set[str], need_dalek: bool) -> set[str]:
    """Returns the advisory ids ignored by cargo audit in root-governed workflow steps."""
    audit_ids: set[str] = set()
    wfs = [f for f in files if re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", f)
           or re.search(r"(^|/)action\.ya?ml$", f)]
    for f in wfs:
        text = read_text(root, f)
        if text is None:
            err(f"{f}: binary workflow file")
            continue
        try:
            doc = parse_yaml(text, f)
        except YamlError as e:
            err(f"cannot parse workflow (fail closed): {e}")
            continue
        if not isinstance(doc, dict):
            err(f"{f}: workflow is not a mapping")
            continue
        oracle_file = under_oracle(f)
        if f.endswith(("action.yml", "action.yaml")) and not f.startswith(".github/workflows"):
            if need_dalek and any(re.search(r"(?i)nightly", t) for t in texts(doc)):
                err(f"{f}: composite action mentions nightly; its RUSTFLAGS cannot be verified")
            ids = set(RUSTSEC_RE.findall("\n".join(texts(doc))))
            if not oracle_file:
                audit_ids |= ids
            continue
        wf_env = doc.get("env") or {}
        if not isinstance(wf_env, dict):
            err(f"{f}: workflow env is not a mapping")
            wf_env = {}
        wf_wd = (((doc.get("defaults") or {}).get("run") or {}) if isinstance(doc.get("defaults"), dict) else {})
        # Ids outside jobs (workflow-level text) are root-governed.
        outside = {k: v for k, v in doc.items() if k != "jobs"}
        if not oracle_file:
            audit_ids |= set(RUSTSEC_RE.findall("\n".join(texts(outside))))
        jobs = doc.get("jobs")
        if not isinstance(jobs, dict):
            err(f"{f}: no jobs mapping")
            continue
        for jid, job in jobs.items():
            where = f"{f}: job {jid}"
            if not isinstance(job, dict):
                err(f"{where}: not a mapping")
                continue
            job_env = job.get("env") or {}
            if not isinstance(job_env, dict):
                err(f"{where}: env is not a mapping")
                job_env = {}
            steps = job.get("steps") or []
            if not isinstance(steps, list):
                err(f"{where}: steps is not a list")
                steps = []
            job_text = "\n".join(texts(job)) + "\n" + "\n".join(texts(outside))
            nightly = re.search(r"(?i)nightly", job_text) is not None
            if need_dalek:
                for scope, env in (("workflow env", wf_env), ("job env", job_env)):
                    for k, v in env.items():
                        if RUSTFLAGS_VARS_RE.match(str(k)) and not env_flags_have_fiat(v, f"{where}: {scope} {k}"):
                            err(f"{where}: {scope} sets {k} without --cfg {FIAT}")
                if nightly and "uses" in job and not steps:
                    err(f"{where}: nightly job calls a reusable workflow; RUSTFLAGS cannot be verified here")
            defaults = job.get("defaults")
            job_wd = None
            if isinstance(defaults, dict) and isinstance(defaults.get("run"), dict):
                job_wd = defaults["run"].get("working-directory")
            if job_wd is None and isinstance(wf_wd, dict):
                job_wd = wf_wd.get("working-directory")
            # ids in job text outside steps are root-governed
            if not oracle_file:
                audit_ids |= set(RUSTSEC_RE.findall("\n".join(texts({k: v for k, v in job.items() if k != "steps"}))))
            for sn, step in enumerate(steps, 1):
                sw = f"{where} step {sn}"
                if not isinstance(step, dict):
                    err(f"{sw}: not a mapping")
                    continue
                step_env = step.get("env") or {}
                if not isinstance(step_env, dict):
                    err(f"{sw}: env is not a mapping")
                    step_env = {}
                run = step.get("run")
                if run is not None and not isinstance(run, str):
                    err(f"{sw}: run is not a string")
                    run = str(run)
                stext = "\n".join(texts(step))
                ids = set(RUSTSEC_RE.findall(stext))
                if ids and not oracle_file:
                    wd = step.get("working-directory", job_wd)
                    if not (run is not None and _oracle_audit(run, wd)):
                        audit_ids |= ids
                if not need_dalek:
                    continue
                for k, v in step_env.items():
                    if RUSTFLAGS_VARS_RE.match(str(k)) and not env_flags_have_fiat(v, f"{sw}: env {k}"):
                        err(f"{sw}: step env sets {k} without --cfg {FIAT}")
                if not nightly:
                    continue
                eff = None
                for env in (step_env, job_env, wf_env):
                    if "RUSTFLAGS" in env:
                        eff = env["RUSTFLAGS"]
                        break
                if not env_flags_have_fiat(eff, sw):
                    err(f"{sw}: nightly job without RUSTFLAGS holding --cfg {FIAT} (step or job env)")
                if run is not None:
                    for line in run.splitlines():
                        if "RUSTFLAGS" in line and FIAT not in line:
                            err(f"{sw}: nightly job changes RUSTFLAGS in its script without the fiat cfg: {line.strip()[:160]}")
    return audit_ids


def _oracle_audit(run: str, wd) -> bool:
    """True iff a run step audits a lockfile under oracle/ and cannot leave it."""
    if not isinstance(wd, str) or "${{" in wd or wd.startswith("/"):
        return False
    if re.search(r"(^|[\s;&|(])(cd|pushd|popd)(\s|$)|--manifest-path|\$\(|`|GITHUB_WORKSPACE", run):
        return False
    base = posixpath.normpath(wd)
    files = re.findall(r"--file(?:\s*=\s*|\s+)[\"']?([^\s\"']+)", run)
    paths = [posixpath.normpath(posixpath.join(base, p)) for p in files] or [base]
    return all(under_oracle(p) for p in paths)


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print("usage: check_advisory_expiry.py ROOT [YYYY-MM-DD]", file=sys.stderr)
        return 2
    root = argv[1]
    if len(argv) == 3:
        if not DATE_RE.fullmatch(argv[2]):
            print("advisory-expiry: today must be YYYY-MM-DD", file=sys.stderr)
            return 2
        today = _dt.date.fromisoformat(argv[2])
    else:
        today = _dt.datetime.now(_dt.timezone.utc).date()
    files = walk(root)

    if not os.path.isfile(os.path.join(root, "deny.toml")):
        err("deny.toml is missing")
        root_ids: set[str] = set()
    else:
        root_ids = deny_ignores(root, "deny.toml", today, strict=True)
    for f in files:
        if f != "deny.toml" and re.search(r"(^|/)\.?deny\.toml$", f) and not under_oracle(f):
            root_ids |= deny_ignores(root, f, today, strict=True)

    audit_ids: set[str] = set()
    for f in files:
        if re.search(r"(^|/)audit\.toml$", f):
            data = load_toml(root, f)
            if data is None:
                continue
            ign = (data.get("advisories") or {}).get("ignore", []) if isinstance(data.get("advisories", {}), dict) else None
            if not isinstance(ign, list) or not all(isinstance(x, str) for x in ign):
                err(f"{f}: advisories.ignore is not a list of ids")
                continue
            for x in ign:
                if not RUSTSEC_RE.fullmatch(x):
                    err(f"{f}: ignore {x!r} is not a RUSTSEC id")
            audit_ids |= set(ign)

    need_dalek = ADVISORY in root_ids or ADVISORY in audit_ids
    # A first pass to learn the audit ids from workflows; need_dalek may grow.
    wf_ids = check_workflows(root, files, root_ids, need_dalek=False)
    if ADVISORY in wf_ids and not need_dalek:
        need_dalek = True
    if need_dalek:
        check_workflows(root, files, root_ids, need_dalek=True)
        # the second pass repeats the parse errors of the first; drop duplicates
        errors[:] = list(dict.fromkeys(errors))
    audit_ids |= wf_ids

    for f in files:
        if under_oracle(f) or re.search(r"(^|/)\.github/workflows/", f) or f in GUARD_FILES:
            continue
        if os.path.splitext(f)[1].lower() in DOC_EXT:
            continue
        text = read_text(root, f)
        if text:
            audit_ids |= set(AUDIT_IGNORE_RE.findall(text))

    for aid in sorted(audit_ids - root_ids):
        err(f"cargo audit ignores {aid} but deny.toml does not (so it has no checked EXPIRES)")

    if need_dalek:
        check_cargo_configs(root, files)
        scan_flags(root, files)
        check_toolchain_files(root, files)

    for e in errors:
        print(f"advisory-expiry: {e}")
    if errors:
        return 1
    print(f"advisory exceptions: ok ({', '.join(sorted(root_ids)) or 'none'}; today {today})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
