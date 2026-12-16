#!/usr/bin/env python3
"""Mutants of crates/dos-govern: each flips one check; `cargo test -p dos-govern` must fail.
The source is restored after each mutant (also on error). Usage:

    python scripts/govern_mutants.py [--cargo "cargo +toolchain"] [--only NAME]

Set CARGO_TARGET_DIR and the toolchain environment as for any cargo call.

Equivalent mutants, not listed (no test can kill them, by construction):
  scope_waiver_chain  checking only the leaf's floor in `check_waiver`: `ScopeTree::add`
                      guarantees every leaf floor contains every ancestor's, so the chain
                      walk is defence in depth;
  sig_canonical_s     dropping dos-core's canonical-S check before `verify_strict`:
                      ed25519-dalek's `verify_strict` also refuses a non-canonical S (the
                      test `non_canonical_s_refused` passes either way).
"""

from __future__ import annotations

import argparse
import shlex
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SRC = REPO / "crates" / "dos-govern" / "src"

MUTANTS = [
    ("admissible_keeps_core_denies", "policy.rs", "if !core.iter().all(|d| p.denies.contains(d)) {", "if false {"),
    ("admissible_no_new_layer0", "policy.rs", "if p.denies.iter().any(|d| d.layer == 0 && !core.contains(d)) {", "if false {"),
    ("admissible_rights_floor", "policy.rs", "if !ALL_RIGHTS.iter().all(|r| p.floor.contains(&Op::Right(*r))) {", "if false {"),
    ("admissible_min_notice", "policy.rs", "if p.notice < MIN_NOTICE {", "if p.notice < 0 {"),
    ("admissible_commons_owned", "policy.rs", "if p.commons.iter().any(|r| reg.owned(*r)) {", "if false {"),
    ("vote_over_owned", "policy.rs", "            && !reg.owned(a.res)\n", ""),
    ("vote_binds_nonvoter", "policy.rs", "            && a.bound.iter().all(|b| a.yes.contains(b))\n", ""),
    ("vote_threshold", "policy.rs", "            && v.k <= yes_count(v, a)\n", "            && v.k <= yes_count(v, a) + 1\n"),
    ("yes_dedup", "policy.rs", "    dedup(&a.yes)\n        .iter()", "    a.yes\n        .iter()"),
    ("tightens_notice", "policy.rs", "        && p.notice <= q.notice\n", "\n"),
    ("tightens_k", "policy.rs", "                    && w.k <= v.k\n", "\n"),
    ("clarity", "policy.rs", "    rs.iter().all(|r| !clear(p, reg, *r) || clear(q, reg, *r))", "    rs.iter().all(|_| true)"),
    ("verify_constitution", "amend.rs", "    if b.constitution != ctx.constitution {", "    if false {"),
    ("verify_base", "amend.rs", "    if b.base != ctx.current.hash()? {", "    if false {"),
    ("verify_notice", "amend.rs", "        if b.not_before < earliest {", "        if b.not_before < earliest - 1 {"),
    ("verify_notice_first_seen", "amend.rs", "    let notice_start = b.proposed_at.max(ctx.first_seen);", "    let notice_start = b.proposed_at;"),
    ("verify_vested", "amend.rs", "        if policy::reduces(ctx.current, &next, g) && !signers.contains(&g.grantor) {", "        if false {"),
    ("verify_owner_sig", "amend.rs", "        if !ok {\n            return Err(GovError::BadSignature);", "        if false {\n            return Err(GovError::BadSignature);"),
    ("verify_nonvacuity", "amend.rs", "    if !policy::permits(&next, ctx.registry, &b.nonvacuity) {", "    if false {"),
    ("verify_witness_source", "amend.rs", "    if b.witness_source != sha256_hex(src.as_bytes()) {", "    if false {"),
    ("verify_witness_count", "amend.rs", "    if attested.len() < ctx.witnesses.threshold() {", "    if attested.is_empty() {"),
    ("verify_witness_axioms", "amend.rs", "            .any(|a| !witness::AXIOM_CEILING.contains(&a.as_str()))", "            .any(|_| false)"),
    ("apply_remove_absent", "amend.rs", "        if v.len() + 1 != before {", "        if false {"),
    ("issuers_single", "issuers.rs", "        if threshold < 2 || keys.len() < threshold {", "        if threshold < 1 || keys.len() < threshold {"),
    ("issuers_outsider", "issuers.rs", "            .filter(|s| self.contains(&s.key) && s.key.verify(domain, payload, &s.sig).is_ok())", "            .filter(|s| s.key.verify(domain, payload, &s.sig).is_ok())"),
    ("tally_split_ballot", "votable.rs", "    let yes: Vec<u64> = yes.difference(&no).copied().collect();", "    let yes: Vec<u64> = yes.into_iter().collect();"),
    ("tally_right", "votable.rs", "    if op.is_right() {\n        return Err(GovError::VoteRightOp);", "    if false {\n        return Err(GovError::VoteRightOp);"),
    ("transition_release", "clarity.rs", "            if !after.titles.contains(t) && !released(t.1, t.0) {", "            if false {"),
    ("handshake_constitution", "federation/handshake.rs", "            || mine.hello.constitution != self.constitution\n", "\n"),
    ("handshake_replay", "federation/handshake.rs", "        if peer.hello.nonce == mine.hello.nonce || self.seen.contains_key(&peer.hello.nonce) {", "        if peer.hello.nonce == mine.hello.nonce {"),
    ("handshake_reuse", "federation/handshake.rs", "        if !self.used.insert(*t) {", "        if { self.used.insert(*t); false } {"),
    ("handshake_skew", "federation/handshake.rs", "        if skew.is_none_or(|d| d > self.max_skew.unsigned_abs()) {", "        if skew.is_none() {"),
    ("scope_floor", "federation/scope.rs", "        if !required.is_subset(&s.floor) {", "        if false {"),
    ("pledge_constitution", "federation/pledge.rs", "        if p.constitution != self.constitution {", "        if false {"),
    ("pledge_exit_window", "federation/pledge.rs", "&& x.since <= e.time && e.time <= t)", "&& e.time <= t && false)"),
    ("authority_threshold", "federation/pledge.rs", "        if threshold == 0 || n < threshold {", "        if threshold == 0 || n + 1 < threshold {"),
    ("export_foreign", "federation/export.rs", "            if !r.concerns(&self.owner) {\n                return Err(GovError::ExportForeignRecord);", "            if false {\n                return Err(GovError::ExportForeignRecord);"),
    ("export_chain", "federation/export.rs", "        if prev != self.head || anchored_head.is_some_and(|h| *h != self.head) {", "        if anchored_head.is_some_and(|h| *h != self.head) {"),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cargo", default="cargo")
    ap.add_argument("--only", default=None)
    a = ap.parse_args()
    cargo = shlex.split(a.cargo)
    killed = survived = 0
    for name, rel, old, new in MUTANTS:
        if a.only and a.only != name:
            continue
        path = SRC / rel
        orig = path.read_bytes()
        text = orig.decode("utf-8")
        if text.count(old) != 1:
            print(f"SETUP {name}: target found {text.count(old)} times in {rel}")
            survived += 1
            continue
        try:
            path.write_bytes(text.replace(old, new).encode("utf-8"))
            p = subprocess.run(cargo + ["test", "-q", "-p", "dos-govern"], cwd=REPO, capture_output=True, text=True, errors="replace")
        finally:
            path.write_bytes(orig)
        if p.returncode != 0:
            killed += 1
            print(f"killed   {name}")
        else:
            survived += 1
            print(f"SURVIVED {name}")
    print(f"govern mutants: {killed} killed, {survived} survived")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())