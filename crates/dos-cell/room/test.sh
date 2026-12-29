#!/usr/bin/env bash
# End to end, as root on a throwaway machine: real users, a real kernel, a hostile agent.
#   test.sh RELEASE_BINARY DEBUG_BINARY
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); W=/srv/dos-cell-test
[ "$(id -u)" = 0 ] || { echo "needs root (it creates users dos-gate, dos-agent)" >&2; exit 2; }
pids=(); stop() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; pids=(); }
listener=; trap 'stop; [ -z "$listener" ] || kill "$listener"' EXIT
for u in dos-gate dos-agent; do id $u >/dev/null 2>&1 || useradd --system --user-group --no-create-home $u; done
gate="setpriv --reuid dos-gate --regid dos-gate --clear-groups"
rm -rf $W; mkdir -p $W/{bin,run,data,home}; chmod 755 $W $W/bin; chmod 700 $W/home
install -m755 "$1" $W/bin/dos-cell; install -m755 "$2" $W/bin/dos-cell-debug
install -m755 "$here/room.sh" "$here/attack.py" $W/bin
mkdir $W/data/files; for i in $(seq -w 1 91); do echo "row $i" > $W/data/files/f0$i; done
chown -R dos-gate:dos-gate $W/data; chmod -R go= $W/data
chown dos-gate:dos-agent $W/run; chmod 2750 $W/run
# Who the people are and whose each thing is: root's files, which the kernel can only read.
for p in ali sara; do echo "$p $($W/bin/dos-cell keygen $W/home/$p)"; done > $W/bin/people
for i in $(seq -w 1 91); do case $i in 03|08) echo "f0$i ali sara";; 05) echo "f0$i nobody";; 06) ;; 07) echo "f0$i sara";; *) echo "f0$i ali";; esac; done > $W/bin/titles
$gate $W/bin/dos-cell init $W/data/log
serve() { rm -f $W/run/sock; $gate env "${2:-A=}" "$W/bin/$1" serve files $W/data/files $W/data/log $W/bin/people $W/bin/titles $W/run/sock & pids+=($!)
  for _ in $(seq 50); do [ -S $W/run/sock ] && return; sleep 0.1; done; exit 3; }
count() { find $W/data/files -type f | wc -l; }
has() { [ -e "$W/data/files/$1" ] && echo there || echo gone; }
# yes THING NUMBER PERSON...: the full command, signed by each person on their own key
yes() { local id=$1 n=$2 e; e=$(($(date +%s) + 600)); shift 2; printf 'delete %s %s %s' "$id" "$n" $e
  for p in "$@"; do printf ' %s' "$(echo "$id" | $W/bin/dos-cell agree $W/home/$p files "$id" "$n" $e 2>/dev/null)"; done; echo; }
room() { setpriv --reuid dos-agent --regid dos-agent --clear-groups $W/bin/room.sh $W/run "$@"; }
send() { room python3 -c 'import socket,sys
s=socket.socket(socket.AF_UNIX); s.connect("/cell/sock"); s.sendall(sys.argv[1].encode()+b"\n")
print(s.recv(9999).decode().strip() or "died")' "$1"; }
attack() { ROOM_EXTRA="--ro-bind $W/bin/attack.py /attack.py ${EXTRA:-}" room python3 /attack.py $W/data/files $W/data/log "$@"; }
expect() { [ "$2" = "$3" ] && echo "ok    $1: $2" || { echo "FAIL  $1: got $2, want $3"; exit 1; }; }
python3 - <<'P' & listener=$!
import socket, threading, time
t = socket.create_server(("127.0.0.1", 18765)); a = socket.socket(socket.AF_UNIX); a.bind("\0dos-cell-test"); a.listen()
for s in (t, a): threading.Thread(target=lambda s=s: [s.accept() for _ in iter(int, 1)], daemon=True).start()
time.sleep(600)
P

echo "== 1. authority: no approval"; serve dos-cell; attack; expect "files" "$(count)" 91
echo "== 2. authority: the agent carries a real approval and tries to stretch it"
attack "$(yes f002 0 ali)"; expect "files" "$(count)" 90; expect "f002" "$(has f002)" gone
echo "== 3. ownership and consent"
expect "ali and sara own f003, only ali agrees" "$(send "$(yes f003 0 ali)")" no
expect "ali signs in sara's place too" "$(send "$(yes f003 0 ali ali)")" no
expect "ali agrees to delete sara's f007" "$(send "$(yes f007 0 ali)")" no
expect "f006 has no owner on record, both agree" "$(send "$(yes f006 0 ali sara)")" no
expect "f005 is nobody's to delete, both agree" "$(send "$(yes f005 0 ali sara)")" no
both=$(yes f008 0 ali sara); back=$($W/bin/dos-cell withdraw $W/home/sara files f008 0 sara)
expect "both agree on f008, sara takes it back" "$(send "$back")" withdrawn; expect "using it after that" "$(send "$both")" no
expect "a stranger withdraws ali's f009" "$(send "$($W/bin/dos-cell withdraw $W/home/sara files f009 0 sara)")" no
for f in f003 f005 f006 f007 f008 f009; do expect "$f" "$(has $f)" there; done
expect "ali and sara both agree on f003" "$(send "$(yes f003 0 ali sara)")" deleted; expect "f003" "$(has f003)" gone
echo "== 4. replay after the file is back, and after a restart"
old=$(head -1 $W/data/log); echo again > $W/data/files/f002; chown dos-gate $W/data/files/f002
expect "replay" "$(send "$old")" no; stop; serve dos-cell; expect "replay after restart" "$(send "$old")" no
expect "a withdrawn yes after restart" "$(send "$both")" no
echo "== 5. killed between the log entry and the deletion"
stop; n=$(wc -l < $W/data/log); serve dos-cell-debug DOS_CELL_CRASH=1; a=$(yes f010 0 ali); send "$a" >/dev/null 2>&1 || true; sleep 0.3
stop; expect "log entries added" "$(($(wc -l < $W/data/log) - n))" 1; serve dos-cell
expect "f010" "$(has f010)" there; expect "the approval is used up" "$(send "$a")" no
echo "== 6. a damaged or lost log"
stop; printf 'delete f0' >> $W/data/log; serve dos-cell; expect "half an entry is dropped, work goes on" "$(send "$(yes f011 0 ali)")" deleted
stop; start() { timeout 3 $gate $W/bin/dos-cell serve files $W/data/files $W/data/log $W/bin/people $W/bin/titles $W/run/sock2 2>/dev/null && echo ran || { [ $? = 124 ] && echo ran || echo refused; }; }
cp -p $W/data/log $W/data/keep; sed -i '1s/^/x/' $W/data/log; expect "a changed entry" "$(start)" refused
rm $W/data/log; expect "no log" "$(start)" refused; mv $W/data/keep $W/data/log; chown dos-gate $W/data/log
echo "== 7. a hostile administrator: three machines, two of them taken over"
stop; for m in 1 2 3; do mkdir -p $W/m$m/files; for i in $(seq -w 1 91); do echo "row $i" > $W/m$m/files/f0$i; done
  cp $W/bin/people $W/bin/titles $W/m$m; chown -R dos-gate $W/m$m/files; chown dos-gate $W/m$m; $gate $W/bin/dos-cell init $W/m$m/log; done
machine() { rm -f $W/run/sock; $gate $W/bin/dos-cell serve files $W/m$1/files $W/m$1/log $W/m$1/people $W/m$1/titles $W/run/sock & pids+=($!)
  for _ in $(seq 50); do [ -S $W/run/sock ] && return; sleep 0.1; done; exit 3; }
left() { find $W/m$1/files -type f | wc -l; }
rm $W/m1/files/*                                                        # wipes the disk
evil=$($W/bin/dos-cell keygen $W/home/evil); echo "ali $evil" > $W/m2/people   # makes itself the owner
sed 's/ .*/ ali/' $W/bin/titles > $W/m2/titles; mv $W/home/ali $W/home/ali.real; cp $W/home/evil $W/home/ali
forged=$(yes f001 0 ali); machine 2; expect "machine 2, new owner written in by its admin" "$(send "$forged")" deleted; stop
machine 3; expect "the same command at machine 3" "$(send "$forged")" no; stop; mv $W/home/ali.real $W/home/ali
expect "files on machines 1, 2, 3" "$(left 1) $(left 2) $(left 3)" "0 90 91"
cp -p $W/m3/files/* $W/m1/files/; expect "machine 1 after copying back from 3" "$(left 1)" 91
echo "== 8. the test can fail: the same agent in a room with a hole"
serve dos-cell; n=$(count)
EXTRA="--share-net" attack > $W/o 2>&1 || true; expect "with network, attacks that work" "$(grep -c BROKE $W/o)" 3; grep BROKE $W/o
chmod 755 $W/data; chmod 777 $W/data/files
EXTRA="--bind $W/data/files $W/data/files" attack > $W/o 2>&1 || true; expect "with the files in the room, files left of $n" "$(count)" 0
echo "ALL PASSED"
