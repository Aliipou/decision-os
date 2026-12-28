#!/usr/bin/env bash
# rv51_sshd_match_leak.sh: red-team probe for PR #51 (task/gate-user).
#
# Claim under test (docs/gate-setup.md, deploy/ssh/sshd_dos-gate.conf): installing the
# shipped snippet as /etc/ssh/sshd_config.d/50-dos-gate.conf (the documented, recommended
# path, since sshd_config.d is included "at the top" on Debian/Ubuntu) only narrows
# authentication/forwarding for the gate's own user, dos-gate, and does not change sshd's
# behaviour for anyone else.
#
# OpenSSH fact being tested: a `Match` block stays in effect for every directive that follows
# it in the CONCATENATED configuration stream (Include is textual splicing), until the next
# `Match` line or end of file -- even across an Include boundary. Ubuntu's stock
# /etc/ssh/sshd_config puts `Include /etc/ssh/sshd_config.d/*.conf` near the very top, with
# most of the real settings (PasswordAuthentication, PermitRootLogin, KbdInteractive, ...)
# AFTER that Include line and with NO subsequent `Match All` to reset context. If the
# shipped `Match User dos-gate` block (which has no matching `Match All`) is spliced in at
# that Include point, every directive below it -- meant for ALL users -- silently applies
# ONLY to sessions matching dos-gate. Sessions for any other user (the real admin, any other
# account) silently fall back to OpenSSH's compiled-in defaults for every setting the host
# admin placed after the Include, e.g. PasswordAuthentication reverts from the admin's "no"
# to OpenSSH's default "yes".
#
# This is not about the agent reaching the gate's secrets (that is already covered by
# task/gate-user's other rows). It is about the shipped file silently disabling the host's
# OWN hardening for every account that is not dos-gate, the moment an admin follows
# docs/gate-setup.md exactly on a standard Debian/Ubuntu host. docs/gate-setup.md's only
# caveat ("If your sshd_config does not include sshd_config.d at the top, put the block at
# the end instead -- a Match block runs to the end of the file") shows the author knows Match
# runs to EOF, but still ships a Match block with no closing `Match All`, and recommends the
# exact top-of-file Include path on which the leak is worst (it leaks across virtually the
# whole rest of the file, not just a tail).
#
# Fails (prints FAIL and exits 1) iff a directive placed AFTER the Include line, intended for
# every user, is NOT effective for a user other than dos-gate once the shipped snippet is
# installed via the documented path.
set -euo pipefail

command -v sshd >/dev/null || { echo "rv51: sshd not installed, cannot run this probe" >&2; exit 2; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SNIPPET="$REPO/deploy/ssh/sshd_dos-gate.conf"
[ -f "$SNIPPET" ] || { echo "rv51: $SNIPPET not found" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Mirror the real Ubuntu/Debian layout: Include near the top (this is where Debian's
# openssh-server package puts it; docs/gate-setup.md explicitly targets this layout -- "Ubuntu,
# Debian" -- as the case where the shipped file goes into sshd_config.d), then normal
# host-wide hardening directives AFTER it, as any admin following standard guides would write.
mkdir -p "$WORK/sshd_config.d"
install -m 0644 "$SNIPPET" "$WORK/sshd_config.d/50-dos-gate.conf"

cat > "$WORK/sshd_config" <<EOF
Include $WORK/sshd_config.d/*.conf
Port 22
HostKey $WORK/fake_host_key
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF

# A throwaway host key so sshd -T does not need to touch /etc.
ssh-keygen -q -t ed25519 -N '' -f "$WORK/fake_host_key"

echo "== config under test =="
cat "$WORK/sshd_config"
echo

echo "== effective PasswordAuthentication for the GATE user (dos-gate), should be 'no' (from the shipped Match block itself) =="
sshd -T -f "$WORK/sshd_config" -C user=dos-gate,host=example,addr=127.0.0.1 2>&1 | grep -i '^passwordauthentication'

echo
echo "== effective PasswordAuthentication for a DIFFERENT user (alice), should also be 'no' (the admin's own line, below the Include) =="
ALICE_PW="$(sshd -T -f "$WORK/sshd_config" -C user=alice,host=example,addr=127.0.0.1 2>&1 | grep -i '^passwordauthentication' || true)"
echo "$ALICE_PW"

echo
echo "== for comparison: the SAME config WITHOUT the shipped snippet installed =="
rm -f "$WORK/sshd_config.d/50-dos-gate.conf"
ALICE_PW_CLEAN="$(sshd -T -f "$WORK/sshd_config" -C user=alice,host=example,addr=127.0.0.1 2>&1 | grep -i '^passwordauthentication' || true)"
echo "$ALICE_PW_CLEAN"

echo
if [ "$ALICE_PW" = "passwordauthentication no" ]; then
  echo "rv51: PASS -- the admin's directive below the Include still applies to a non-gate user"
  exit 0
else
  echo "rv51: FAIL -- installing deploy/ssh/sshd_dos-gate.conf at the documented path"
  echo "       silently dropped 'PasswordAuthentication no' for user 'alice' (got: '$ALICE_PW'"
  echo "       vs. '$ALICE_PW_CLEAN' without the snippet). The shipped Match block has no"
  echo "       closing 'Match All' and leaks into every directive that follows it in the file."
  exit 1
fi
