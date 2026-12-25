#!/usr/bin/env bash
# Run a command in the room: no network, no host files, no other processes, no privileges, no
# inherited environment. The only thing that leads out is /cell/sock. Start it as the agent's
# own user. Extra bwrap options (e.g. --ro-bind model /model) go in ROOM_EXTRA.
#   room.sh SOCKET_DIR COMMAND [ARG...]
set -euo pipefail
sock=$1; shift
# shellcheck disable=SC2086
exec bwrap --unshare-all --unshare-user --disable-userns --cap-drop ALL \
  --die-with-parent --new-session --clearenv --setenv PATH /usr/local/bin:/usr/bin --setenv HOME /tmp \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$sock" /cell ${ROOM_EXTRA:-} \
  --chdir /tmp -- "$@"
