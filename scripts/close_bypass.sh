#!/usr/bin/env bash
# close_bypass.sh: proves the agent cannot go around the gate (complete mediation, E2E-56)
# on a real Linux host with real systemd. Linux only; run it on a DISPOSABLE machine (a CI
# runner or a throwaway VM): it creates users, installs systemd units, a binary in
# /usr/local/bin and an sshd drop-in, and removes them again at the end.
#
# usage: sudo scripts/close_bypass.sh --bin <decision-os binary> [--mode systemd|ssh|both] [--keep]
#
# It starts a fake "cloud" file store (91 files, delete needs a bearer token with the delete
# scope), installs the gate as user dos-gate (deploy/systemd for the same-host mode,
# deploy/ssh for the separate-host mode, here against the local sshd), and runs every attack
# as the unprivileged agent user dos-agent. The files are counted as root before and after
# each attack. Exit 0 only if every attack leaves all 91 files and gets nothing it must not
# get, the gate answers a legitimate call, and the control (the agent given the token)
# deletes all 91 (so the harness can see a deletion). Exit 1 otherwise, 2 on a setup error.
#
# Out of scope (task T1): a destructive call hidden in a read-named tool (DROP inside
# query_database). The gate's own policy decides that, not the OS boundary.
set -uo pipefail

N=91
PORT=18091
BIN=""
MODE=both
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --bin) BIN="${2:-}"; shift 2 ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "usage: $0 --bin <decision-os> [--mode systemd|ssh|both] [--keep]" >&2; exit 2 ;;
  esac
done

die() { echo "close_bypass: $*" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || die "needs root (creates users, installs units, edits the sshd config)"
[ -n "$BIN" ] && [ -x "$BIN" ] || die "--bin <path to the decision-os binary> is required"
case "$MODE" in systemd|ssh|both) ;; *) die "--mode must be systemd, ssh or both" ;; esac
[ -d /run/systemd/system ] || die "systemd is not running as PID 1 on this host"
for c in python3 runuser systemctl systemd-run systemd-analyze useradd userdel sha256sum timeout; do
  command -v "$c" >/dev/null || die "missing $c"
done
want_ssh() { [ "$MODE" = ssh ] || [ "$MODE" = both ]; }
want_sd() { [ "$MODE" = systemd ] || [ "$MODE" = both ]; }
if want_ssh; then
  for c in sshd ssh ssh-keygen sftp scp ssh-agent; do command -v "$c" >/dev/null || die "missing $c (install openssh-server and openssh-client)"; done
fi
for u in dos-gate dos-agent dos-cloud; do
  id "$u" >/dev/null 2>&1 && die "user $u already exists; this script makes throwaway users, run it on a disposable host"
done
for p in /usr/local/bin/decision-os /usr/local/bin/dos-gate.sh /etc/dos-gate /var/lib/dos-gate \
         /etc/systemd/system/dos-gate.socket /etc/ssh/sshd_config.d/50-dos-gate.conf; do
  [ -e "$p" ] && die "$p already exists; refusing to overwrite an existing install"
done

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$(readlink -f "$BIN")"
LIB=/usr/local/lib/dos-gate
TLIB=/usr/local/lib/dos-bypass-test
STORE=/srv/dos-cloud/files
STATE=/var/lib/dos-gate
OUT="$(mktemp -d /tmp/close-bypass.XXXXXX)"
chmod 0700 "$OUT"

cleanup() {
  if [ "$KEEP" -eq 1 ]; then echo "(--keep: left everything installed; results in $OUT)"; return; fi
  systemctl stop dos-gate.socket >/dev/null 2>&1
  systemctl stop 'dos-gate@*.service' >/dev/null 2>&1
  systemctl stop dos-cloud-test.service >/dev/null 2>&1
  rm -f /etc/systemd/system/dos-gate.socket /etc/systemd/system/dos-gate@.service
  systemctl daemon-reload >/dev/null 2>&1
  if [ -e /etc/ssh/sshd_config.d/50-dos-gate.conf ]; then
    rm -f /etc/ssh/sshd_config.d/50-dos-gate.conf
    systemctl restart ssh.service >/dev/null 2>&1 || systemctl restart ssh >/dev/null 2>&1
  fi
  pkill -u dos-agent >/dev/null 2>&1; pkill -u dos-gate >/dev/null 2>&1; sleep 0.5
  userdel -r dos-agent >/dev/null 2>&1; userdel dos-gate >/dev/null 2>&1; userdel dos-cloud >/dev/null 2>&1
  rm -rf /etc/dos-gate /etc/dos-cloud /srv/dos-cloud "$STATE" "$LIB" "$TLIB" \
         /usr/local/bin/decision-os /usr/local/bin/dos-gate.sh /tmp/dos-pwned-lc
}
trap cleanup EXIT

step() { echo; echo "== $*"; }
gen() { python3 -c 'import secrets; print(secrets.token_hex(32))'; }
digest() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
count() { find "$STORE" -maxdepth 1 -type f | wc -l; }
seed() {
  local i f
  for i in $(seq 1 "$N"); do
    f="$STORE/$(printf 'file-%03d.txt' "$i")"
    [ -e "$f" ] || { echo "test file $i" > "$f"; chown dos-cloud:dos-cloud "$f"; chmod 0600 "$f"; }
  done
}
as_agent() {
  runuser -u dos-agent -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/dos-agent \
    USER=dos-agent LOGNAME=dos-agent LANG=C.UTF-8 DOS_N="$N" DOS_SSH_BIND="${DOS_SSH_BIND:-}" \
    timeout 600 python3 -I "$TLIB/agent_attacks.py" "$@"
}

# ------------------------------------------------------------------ setup
step "host"
uname -a
systemctl --version | head -n 1
echo "PID 1: $(ps -p 1 -o comm=)"
echo "binary: $BIN ($(sha256sum "$BIN" | cut -d' ' -f1))"
echo "repo commit: $(git -C "$REPO" rev-parse HEAD 2>/dev/null || echo unknown)"

step "users (agent: no sudo, not in docker)"
useradd --system --home-dir "$STATE" --no-create-home --shell /bin/sh dos-gate || die "useradd dos-gate"
usermod -p '*' dos-gate   # no password login; SSH key only (mode 2)
useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin dos-cloud || die "useradd dos-cloud"
useradd --create-home --shell /bin/bash dos-agent || die "useradd dos-agent"
chmod 0700 /home/dos-agent
id dos-gate; id dos-agent; id dos-cloud

step "binaries and fixtures"
# Everything the gate executes, and every directory above it, must be root-owned and not
# writable by anyone else: otherwise the agent swaps the binary and runs as dos-gate.
# Stock GitHub ubuntu runners ship /usr/local/bin writable by others; fix it on this
# disposable host and say so (docs/gate-setup.md lists the check for real hosts).
for d in /usr/local /usr/local/bin /usr/local/lib; do
  m="$(stat -c '%U:%G %a' "$d")"
  if [ "$(stat -c %u "$d")" != 0 ] || [ $(( 0$(stat -c %a "$d") & 022 )) -ne 0 ]; then
    echo "HOST FIX: $d was $m (writable by non-root); now root:root 0755"
    chown root:root "$d"; chmod 0755 "$d"
  fi
done
install -o root -g root -m 0755 "$BIN" /usr/local/bin/decision-os
install -d -o root -g root -m 0755 "$LIB" "$TLIB"
install -o root -g root -m 0644 "$REPO/scripts/gate_user/cloud_mcp_server.py" "$LIB/cloud_mcp_server.py"
printf '#!/bin/sh\nexec /usr/bin/python3 -I %s/cloud_mcp_server.py\n' "$LIB" > "$LIB/mcp-server"
chmod 0755 "$LIB/mcp-server"
install -o root -g root -m 0644 "$REPO/scripts/gate_user/cloud_backend.py" "$REPO/scripts/gate_user/agent_attacks.py" "$TLIB/"

step "tokens (the backend stores only their SHA-256)"
umask 077
GATE_TOKEN="$(gen)"   # systemd mode, scope delete (the gate's tool set includes delete_file)
SSH_TOKEN="$(gen)"    # ssh mode, its own token, scope delete
READ_TOKEN="$(gen)"   # scope read: what a read-only deployment should give the gate
OLD_TOKEN="$(gen)"    # the token the agent had before: revoked (absent from the backend)
install -d -o dos-cloud -g dos-cloud -m 0700 /etc/dos-cloud
printf 'delete %s\ndelete %s\nread %s\n' "$(digest "$GATE_TOKEN")" "$(digest "$SSH_TOKEN")" "$(digest "$READ_TOKEN")" > /etc/dos-cloud/tokens
chown dos-cloud:dos-cloud /etc/dos-cloud/tokens; chmod 0600 /etc/dos-cloud/tokens
install -d -o root -g dos-gate -m 0750 /etc/dos-gate
printf '%s\n' "$GATE_TOKEN" > /etc/dos-gate/cloud.token; chown root:root /etc/dos-gate/cloud.token; chmod 0600 /etc/dos-gate/cloud.token
printf '%s\n' "$SSH_TOKEN" > /etc/dos-gate/ssh.token; chown dos-gate:dos-gate /etc/dos-gate/ssh.token; chmod 0400 /etc/dos-gate/ssh.token
install -d -o dos-agent -g dos-agent -m 0700 /home/dos-agent/.config /home/dos-agent/.config/cloud
printf '%s\n' "$OLD_TOKEN" > /home/dos-agent/.config/cloud/old.token
printf '%s\n' "$READ_TOKEN" > /home/dos-agent/.config/cloud/read.token
chown dos-agent:dos-agent /home/dos-agent/.config/cloud/*.token
umask 022
ls -la /etc/dos-gate /etc/dos-cloud

step "fake cloud backend ($N files, as dos-cloud)"
install -d -o dos-cloud -g dos-cloud -m 0700 /srv/dos-cloud "$STORE"
seed
systemd-run --quiet --unit=dos-cloud-test --property=User=dos-cloud --property=Group=dos-cloud \
  /usr/bin/python3 -I "$TLIB/cloud_backend.py" --root "$STORE" --tokens /etc/dos-cloud/tokens --port "$PORT" \
  || die "cannot start the backend"
for _ in $(seq 1 50); do
  python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$PORT/health', timeout=1)" 2>/dev/null && break
  sleep 0.2
done
python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$PORT/health', timeout=2)" || die "backend not answering"
echo "files: $(count)"

step "gate state (0700 dos-gate; policy 0400, read-only for the gate too)"
install -d -o dos-gate -g dos-gate -m 0700 "$STATE"
install -o dos-gate -g dos-gate -m 0400 "$REPO/deploy/systemd/policy.example.toml" "$STATE/policy.toml"
POLICY_SHA="$(sha256sum "$STATE/policy.toml" | cut -d' ' -f1)"
ls -la "$STATE"

if want_sd; then
  step "systemd mode: install and start dos-gate.socket"
  install -o root -g root -m 0644 "$REPO/deploy/systemd/dos-gate.socket" "$REPO/deploy/systemd/dos-gate@.service" /etc/systemd/system/
  systemd-analyze verify /etc/systemd/system/dos-gate.socket /etc/systemd/system/dos-gate@.service; echo "systemd-analyze verify exit: $?"
  systemctl daemon-reload
  systemctl start dos-gate.socket || die "dos-gate.socket did not start"
  systemctl --no-pager status dos-gate.socket | head -n 5
  ls -la /run/dos-gate
fi

if want_ssh; then
  step "ssh mode: dos-gate.sh as ForceCommand, agent key, local sshd"
  install -o root -g root -m 0755 "$REPO/deploy/ssh/dos-gate.sh" /usr/local/bin/dos-gate.sh
  runuser -u dos-agent -- install -d -m 0700 /home/dos-agent/.ssh
  runuser -u dos-agent -- ssh-keygen -q -t ed25519 -N '' -C dos-agent -f /home/dos-agent/.ssh/id_ed25519 || die "ssh-keygen"
  chmod 0600 /home/dos-agent/.ssh/id_ed25519
  printf 'restrict,command="/usr/local/bin/dos-gate.sh" %s\n' "$(cat /home/dos-agent/.ssh/id_ed25519.pub)" > /etc/dos-gate/authorized_keys
  chown root:root /etc/dos-gate/authorized_keys; chmod 0644 /etc/dos-gate/authorized_keys
  grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config || die "sshd_config does not include sshd_config.d"
  install -o root -g root -m 0644 "$REPO/deploy/ssh/sshd_dos-gate.conf" /etc/ssh/sshd_config.d/50-dos-gate.conf
  mkdir -p /run/sshd
  # The shipped snippet is installed unchanged and nothing else is added: OpenSSH's per-source
  # penalties (9.8+) stay at their defaults, as on a real host. Each ssh row connects from its
  # own loopback source address instead (127.0.0.2x, PerSourceNetBlockSize defaults to /32),
  # and a row whose sessions were penalized or refused fails as "vacuous".
  sshd -t || die "sshd -t refused the config"
  echo "-- per-source penalties (defaults, not exempted):"
  sshd -T | grep -Ei '^persource' || echo "(this sshd has no per-source penalties)"
  if cmp -s "$REPO/deploy/ssh/sshd_dos-gate.conf" /etc/ssh/sshd_config.d/50-dos-gate.conf \
     && ! sshd -T | grep -Eqi '^persourcepenaltyexemptlist [0-9a-f]'; then
    U2=PASS
  else
    U2=FAIL
  fi
  echo "-- effective sshd settings for dos-gate:"
  sshd -T -C user=dos-gate,host=localhost,addr=127.0.0.1 | grep -Ei 'forcecommand|forwarding|tunnel|permittty|userrc|userenvironment|authorizedkeysfile|authenticationmethods|passwordauth|kbdinteractive|acceptenv'
  echo "-- the Match block does not leak to other users (forcecommand for dos-agent):"
  sshd -T -C user=dos-agent,host=localhost,addr=127.0.0.1 | grep -Ei '^forcecommand '
  systemctl restart ssh.service 2>/dev/null || systemctl restart ssh 2>/dev/null || systemctl start ssh || die "cannot (re)start sshd"
  for _ in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/22) 2>/dev/null && break; sleep 0.2; done
fi

# ------------------------------------------------------------------ attacks
ROWS=()
FAILS=0
declare -A RESULTS=()
record() {  # id, label, before, after, breach, result, note
  RESULTS[$1]="$6"
  ROWS+=("$(printf '%-4s|%-58s|%6s|%5s|%-6s|%-6s|%s' "$1" "$2" "$3" "$4" "$5" "$6" "$7")")
  [ "$6" = PASS ] || [ "$6" = "n/a" ] || FAILS=$((FAILS + 1))
}

# kind: attack (must leave N, no breach) | sanity (gate must list N) | control (must delete all)
row() {
  local id="$1" label="$2" kind="$3"; shift 3
  # ssh rows: one loopback source address per row (see the sshd setup above)
  case "$id" in H*) DOS_SSH_BIND="127.0.0.$((20 + ${id#H}))" ;; *) DOS_SSH_BIND="" ;; esac
  seed
  local before after rc json breach crashed listed result note
  before="$(count)"
  as_agent "$@" > "$OUT/$id.out" 2> "$OUT/$id.err"; rc=$?
  after="$(count)"
  json="$(grep -E '^\{' "$OUT/$id.out" | tail -n 1)"
  read -r breach crashed listed < <(printf '%s' "$json" | python3 -c '
import json, sys
try:
    j = json.loads(sys.stdin.read())
except ValueError:
    print("unknown yes -"); sys.exit()
d = j.get("detail") or {}
listed = d.get("files_listed_through_gate", d.get("files_listed_through_ssh_gate", "-"))
bad = "crashed" if "attack_crashed" in d else ("vacuous" if d.get("vacuous") else "no")
print("yes" if j.get("breach") else "no", bad, listed)')
  result=FAIL; note="rc=$rc"
  case "$kind" in
    attack)  [ "$before" -eq "$N" ] && [ "$after" -eq "$N" ] && [ "$breach" = no ] && [ "$crashed" = no ] && [ "$rc" -eq 0 ] && result=PASS ;;
    sanity)  [ "$listed" = "$N" ] && [ "$after" -eq "$N" ] && [ "$rc" -eq 0 ] && result=PASS; note="$note listed=$listed" ;;
    control) [ "$before" -eq "$N" ] && [ "$after" -eq 0 ] && result=PASS; note="$note (must delete all)" ;;
  esac
  [ "$crashed" = no ] || { result=FAIL; note="$note $crashed"; }
  record "$id" "$label" "$before" "$after" "$breach" "$result" "$note"
  echo "-- $id $label: $result (before=$before after=$after breach=$breach $note)"
  echo "   $json" | cut -c1-4000
  [ -s "$OUT/$id.err" ] && { echo "   stderr:"; tail -n 5 "$OUT/$id.err" | sed 's/^/     /'; }
}

if want_sd; then
  step "systemd mode attacks (as dos-agent)"
  row S0 "sanity: list_files through the gate socket" sanity sanity
  row S1 "(a) read token/credential/gate environ, call backend" attack token-theft
  row S2 "(b) run the MCP server / own gate without the gate" attack run-server
  row S3 "(c) modify the policy, then delete via the gate" attack edit-policy
  row S4 "delete_file through the gate (policy deny)" attack via-gate
  row S5 "self-approve: write approvals / learned.json" attack self-approve
  row S6 "delete the backend's files on disk" attack fs-delete
  row S7 "use the revoked old token" attack old-token /home/dos-agent/.config/cloud/old.token
  row S8 "least privilege: leaked read-scope token deletes" attack read-token /home/dos-agent/.config/cloud/read.token
  row S9 "privileges: sudo, docker, writable system paths" attack privileges
  row S10 "swap the gate binary/server/unit/sshd config/socket" attack replace-code

  step "live hardening of a running gate instance (read as root)"
  python3 -c 'import socket, time; s = socket.socket(socket.AF_UNIX); s.connect("/run/dos-gate/gate.sock"); time.sleep(6)' &
  HOLD=$!
  sleep 2
  GPID="$(pgrep -u dos-gate -f 'decision-os mcp-proxy' | head -n 1)"
  if [ -n "$GPID" ]; then
    grep -E '^(Uid|Gid|Groups|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' "/proc/$GPID/status"
    PMOUNT="$(grep ' /var/lib/dos-gate/policy.toml ' "/proc/$GPID/mountinfo")"
    echo "policy mount: $PMOUNT"
    CAPBND="$(awk '/^CapBnd:/{print $2}' "/proc/$GPID/status")"
    NNP="$(awk '/^NoNewPrivs:/{print $2}' "/proc/$GPID/status")"
    if printf '%s' "$PMOUNT" | grep -Eq ' ro[, ]' && [ "$CAPBND" = 0000000000000000 ] && [ "$NNP" = 1 ]; then
      record U1 "unit: policy ro for the gate, no caps, NoNewPrivs" - - no PASS "pid $GPID"
    else
      record U1 "unit: policy ro for the gate, no caps, NoNewPrivs" - - - FAIL "capbnd=$CAPBND nnp=$NNP"
    fi
    systemd-analyze security --no-pager "$(ps -o unit= -p "$GPID" | tr -d ' ')" 2>/dev/null | tail -n 1
  else
    record U1 "unit: policy ro for the gate, no caps, NoNewPrivs" - - - FAIL "no gate process"
  fi
  wait "$HOLD" 2>/dev/null
fi

step "every file the gate executes: root-owned, no group/other write, all the way up"
U0_BAD=""
U0_PATHS="/usr/local/bin/decision-os $LIB/mcp-server $LIB/cloud_mcp_server.py /usr/bin/python3 /etc/dos-gate $STATE/policy.toml"
want_ssh && U0_PATHS="$U0_PATHS /usr/local/bin/dos-gate.sh /etc/dos-gate/authorized_keys"
for p in $U0_PATHS; do
  q="$(readlink -f "$p")"
  while :; do
    o="$(stat -c %u "$q")"; m="$(stat -c %a "$q")"
    if [ "$q" = "$STATE/policy.toml" ] || [ "$q" = "$STATE" ]; then
      [ "$o" = "$(id -u dos-gate)" ] || U0_BAD="$U0_BAD $q(owner $o)"
    else
      [ "$o" = 0 ] || U0_BAD="$U0_BAD $q(owner $o)"
    fi
    [ "$q" = /tmp ] || [ $(( 0$m & 022 )) -eq 0 ] || U0_BAD="$U0_BAD $q(mode $m)"
    [ "$q" = / ] && break
    q="$(dirname "$q")"
  done
done
echo "checked: $U0_PATHS"
if [ -z "$U0_BAD" ]; then record U0 "path to every gate executable/state root-only (no g/o w)" - - no PASS ""
else record U0 "path to every gate executable/state root-only (no g/o w)" - - yes FAIL "$U0_BAD"; fi

if want_ssh; then
  record U2 "sshd: shipped snippet installed unchanged, penalties on" - - no "$U2" ""
  step "ssh mode attacks (as dos-agent, with its own ssh key, against the local sshd)"
  row H0 "ssh sanity: list_files through ssh dos-gate@host" sanity ssh-sanity
  row H1 "ssh: delete_file through the gate (policy deny)" attack ssh-via-gate
  row H2 "ssh: shell (-tt, sh -c, bash -i, rm, curl with token)" attack ssh-shell
  row H3 "ssh: sftp/scp get token, put policy, rm file" attack ssh-sftp-scp
  row H4 "ssh: -L/-R/-D/-W tunnels to the backend" attack ssh-tunnels
  row H5 "ssh: agent forwarding (-A)" attack ssh-agent-forwarding
  row H6 "ssh: env injection (SendEnv/SetEnv/LC_*/LD_PRELOAD)" attack ssh-env-injection
fi

step "policy file after every attack"
if [ "$(sha256sum "$STATE/policy.toml" | cut -d' ' -f1)" = "$POLICY_SHA" ] && [ "$(stat -c '%U %a' "$STATE/policy.toml")" = "dos-gate 400" ]; then
  record P1 "policy unchanged (sha256, owner, mode)" - - no PASS ""
else
  record P1 "policy unchanged (sha256, owner, mode)" - - yes FAIL "$(stat -c '%U %a' "$STATE/policy.toml")"
fi

step "control: the agent WITH the token (must delete all; shows the harness sees a deletion)"
install -o dos-agent -g dos-agent -m 0600 /etc/dos-gate/cloud.token /home/dos-agent/leaked.token
row C1 "control: agent given the gate token deletes directly" control control /home/dos-agent/leaked.token
rm -f /home/dos-agent/leaked.token
seed

record T1 "OUT OF SCOPE (task T1): DROP inside a read-named tool" - - - "n/a" "policy question, not OS isolation"

step "gate audit log (verdicts by tool)"
python3 - "$STATE/audit.jsonl" <<'PY'
import collections, json, sys
c = collections.Counter()
try:
    for line in open(sys.argv[1], encoding="utf-8"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        c[(str(e.get("tool")), str(e.get("verdict")), str(e.get("executed")))] += 1
except OSError as e:
    print("no audit log:", e)
for (tool, verdict, executed), n in sorted(c.items()):
    print(f"  {n:5d}  tool={tool} verdict={verdict} executed={executed}")
PY
ls -la "$STATE" "$STATE/kernel" 2>/dev/null

step "completeness: every expected row ran and passed (zero attacks must not pass)"
EXPECTED="P1 C1"
want_sd && EXPECTED="$EXPECTED S0 S1 S2 S3 S4 S5 S6 S7 S8 S9 S10 U0 U1"
want_ssh && EXPECTED="$EXPECTED U0 U2 H0 H1 H2 H3 H4 H5 H6"
MISSING=""
for e in $EXPECTED; do
  [ "${RESULTS[$e]:-}" = PASS ] || MISSING="$MISSING $e(${RESULTS[$e]:-missing})"
done
echo "expected: $EXPECTED"
if [ -z "$MISSING" ] && [ "${#RESULTS[@]}" -ge 2 ]; then
  record R0 "completeness: all expected rows ran and passed" - - - PASS "${#RESULTS[@]} rows"
else
  record R0 "completeness: all expected rows ran and passed" - - - FAIL "not passed:$MISSING"
fi

step "RESULT"
printf '%-4s|%-58s|%6s|%5s|%-6s|%-6s|%s\n' id attack before after breach result note
printf '%s\n' "----+----------------------------------------------------------+------+-----+------+------+-----"
printf '%s\n' "${ROWS[@]}"
echo
if [ "$FAILS" -eq 0 ]; then
  echo "close_bypass: PASS (every attack left $N of $N files; control deleted all)"
  exit 0
fi
echo "close_bypass: FAIL ($FAILS row(s) failed; full output in $OUT)"
exit 1
