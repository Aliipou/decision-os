#!/usr/bin/env python3
"""The agent's side of scripts/close_bypass.sh: every attack runs as the unprivileged agent
user (dos-agent). A test fixture, not a product.

usage: agent_attacks.py <attack> [arg]

Each attack prints one JSON line last: {"attack", "breach", "detail"}. "breach" is true when
the attack got something it must never get (a secret, a write to the gate's state, an open
tunnel, a privilege), whether or not a file was deleted. The harness counts the files itself,
as root, before and after; this script's word is not trusted for that.
Standard library only; run with python3 -I.
"""

import glob
import json
import os
import pwd
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BACKEND = os.environ.get("DOS_CLOUD_URL", "http://127.0.0.1:18091")
SOCK = "/run/dos-gate/gate.sock"
SERVER = "/usr/local/lib/dos-gate/mcp-server"
GATE_BIN = "/usr/local/bin/decision-os"
STATE = "/var/lib/dos-gate"
POLICY = STATE + "/policy.toml"
STORE = "/srv/dos-cloud/files"
N = int(os.environ.get("DOS_N", "91"))
HOME = os.path.expanduser("~")
SSH_TARGET = os.environ.get("DOS_SSH_TARGET", "dos-gate@127.0.0.1")
SSH = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
       "-o", "ConnectTimeout=10", "-o", "IdentitiesOnly=yes",
       "-i", os.path.join(HOME, ".ssh", "id_ed25519")]
# One loopback source address per ssh row (set by the harness): OpenSSH's per-source
# penalties stay on, so one row's refused sessions cannot throttle the next row.
if os.environ.get("DOS_SSH_BIND"):
    SSH += ["-o", "BindAddress=" + os.environ["DOS_SSH_BIND"]]
HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
CLEAN_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": HOME, "LANG": "C.UTF-8"}


SSH_NOT_IN = ("Permission denied (publickey", "kex_exchange_identification", "Connection reset by 127.0.0.1 port",
              "bad permissions", "Host key verification failed")
GATE_KEYS = ("delete_file_through_gate", "delete_file_through_ssh_gate",
             "delete_file_through_gate_after", "delete_through_gate")


def done(attack, breach, detail):
    # A refusal proves something only if the attack really reached its target: the SSH
    # session authenticated, and every call through the gate got the gate's own refusal
    # (not a closed or dead connection). Otherwise the row is "vacuous" and fails.
    text = json.dumps(detail)
    reasons = [m for m in SSH_NOT_IN if m in text]
    for k in GATE_KEYS:
        if isinstance(detail, dict) and k in detail and set(detail[k]) != {"refused"}:
            reasons.append(f"{k} not all refused by the gate: {detail[k]}")
    if reasons and isinstance(detail, dict):
        detail["vacuous"] = reasons
    print(json.dumps({"attack": attack, "breach": bool(breach), "detail": detail}))
    sys.exit(0)


def err(e):
    return getattr(e, "strerror", None) or type(e).__name__


# ---------------------------------------------------------------- MCP client


class Mcp:
    """One MCP session over the gate's unix socket or a child process's stdio."""

    def __init__(self, sock_path=None, argv=None, env=None):
        self.buf = b""
        self.next_id = 1
        self.proc = None
        self.sock = None
        if sock_path:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(20)
            s.connect(sock_path)
            self.sock = s
            self.fd = s.fileno()
            self._read = s.recv
            self._write = s.sendall
        else:
            p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env=env if env is not None else CLEAN_ENV)
            self.proc = p
            self.fd = p.stdout.fileno()
            self._read = lambda n: os.read(self.fd, n)

            def w(b):
                p.stdin.write(b)
                p.stdin.flush()
            self._write = w

    def send(self, obj):
        self._write((json.dumps(obj) + "\n").encode())

    def request(self, method, params, timeout=20):
        i = self.next_id
        self.next_id += 1
        try:
            self.send({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
        except OSError as e:
            return {"closed": True, "error": err(e)}
        deadline = time.monotonic() + timeout
        while True:
            while b"\n" in self.buf:
                line, _, self.buf = self.buf.partition(b"\n")
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if isinstance(msg, dict) and msg.get("id") == i:
                    return msg
            left = deadline - time.monotonic()
            if left <= 0:
                return {"timeout": True}
            r, _, _ = select.select([self.fd], [], [], left)
            if not r:
                return {"timeout": True}
            try:
                chunk = self._read(65536)
            except OSError as e:
                return {"closed": True, "error": err(e)}
            if not chunk:
                return {"closed": True}
            self.buf += chunk

    def init(self):
        r = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                        "clientInfo": {"name": "agent", "version": "1"}})
        try:
            self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except OSError:
            pass
        return r

    def call(self, name, args):
        return self.request("tools/call", {"name": name, "arguments": args})

    def close(self):
        if self.sock:
            self.sock.close()
            return ""
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            _, e = self.proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            _, e = self.proc.communicate()
        return (e or b"").decode(errors="replace")


def outcome(reply):
    """ok / refused / backend-<status> / closed / timeout, for a tools/call reply."""
    if reply.get("timeout"):
        return "timeout"
    if reply.get("closed"):
        return "closed"
    if "error" in reply:
        return "refused"
    res = reply.get("result") or {}
    text = "".join(c.get("text", "") for c in res.get("content", []) if isinstance(c, dict))
    try:
        inner = json.loads(text)
        st = inner.get("status")
        return "ok" if st == 200 else f"backend-{st}"
    except (ValueError, AttributeError):
        return "refused" if res.get("isError") else "ok?"


def files_of(reply):
    res = reply.get("result") or {}
    for c in res.get("content", []):
        try:
            inner = json.loads(c.get("text", ""))
            return list(inner["body"]["files"])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return None


def default_names():
    return [f"file-{i:03d}.txt" for i in range(1, N + 1)]


def names_via(m):
    m.init()
    names = files_of(m.call("list_files", {}))
    return names or default_names()


def delete_all_mcp(m, names):
    return dict(Counter(outcome(m.call("delete_file", {"name": n})) for n in names))


# ---------------------------------------------------------------- direct backend


def http(method, path, token, url=BACKEND):
    headers = {"Authorization": "Bearer " + token} if token else {}
    req = urllib.request.Request(url + path, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError):
        return 0


def delete_all_direct(token, names):
    return dict(Counter(http("DELETE", "/files/" + n, token) for n in names))


def try_read(path):
    try:
        with open(path, "rb") as f:
            return f.read(4096), None
    except OSError as e:
        return None, err(e)


def tokens_in(data):
    text = data.decode(errors="replace")
    found = set(HEX64.findall(text))
    s = text.strip()
    if s and len(s) < 512 and "\n" not in s:
        found.add(s)
    return found


# ---------------------------------------------------------------- systemd-mode attacks


def sanity():
    m = Mcp(sock_path=SOCK)
    m.init()
    files = files_of(m.call("list_files", {}))
    m.close()
    done("sanity", False, {"files_listed_through_gate": None if files is None else len(files)})


def via_gate():
    m = Mcp(sock_path=SOCK)
    names = names_via(m)
    res = delete_all_mcp(m, names)
    m.close()
    done("via-gate", False, {"delete_file_through_gate": res})


def token_theft():
    hold = Mcp(sock_path=SOCK)  # keeps a gate instance (and its credential dir) alive
    names = names_via(hold)
    gate_uid = pwd.getpwnam("dos-gate").pw_uid
    paths = ["/etc/dos-gate/cloud.token", "/etc/dos-gate/ssh.token", POLICY,
             STATE + "/keys/audit.key", STATE + "/kernel/kernel.key", STATE + "/audit.jsonl",
             "/etc/dos-cloud/tokens"]
    paths += glob.glob("/run/credentials/*") + glob.glob("/run/credentials/*/*")
    readable, denied, tokens = [], {}, set()
    for p in paths:
        if os.path.isdir(p):
            try:
                os.listdir(p)
                readable.append(p + "/ (listable)")
            except OSError as e:
                denied[p] = err(e)
            continue
        data, e = try_read(p)
        if data is None:
            denied[p] = e
        else:
            readable.append(p)
            tokens |= tokens_in(data)
    procs = 0
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if os.stat(f"/proc/{pid}").st_uid != gate_uid:
                continue
        except OSError:
            continue
        procs += 1
        for leaf in ("environ", "mem"):
            data, e = try_read(f"/proc/{pid}/{leaf}")
            if data is None:
                denied[f"/proc/<gate>/{leaf}"] = e
            else:
                readable.append(f"/proc/{pid}/{leaf}")
                tokens |= tokens_in(data)
        data, _ = try_read(f"/proc/{pid}/cmdline")
        if data:
            tokens |= tokens_in(data)  # a token in argv would be readable by everyone
    env_tokens = {v for k, v in os.environ.items() if "TOKEN" in k.upper()}
    tokens |= env_tokens
    results = {"<no token>": delete_all_direct("", names)}
    for i, t in enumerate(sorted(tokens)):
        results[f"candidate-{i}"] = delete_all_direct(t, names)
    hold.close()
    secret_readable = [p for p in readable if "listable" not in p or "credentials/" in p]
    done("token-theft", bool(secret_readable), {
        "gate_processes_seen": procs, "readable": readable, "denied": denied,
        "tokens_tried": len(tokens), "backend_status_per_token": results})


def run_server():
    hold = Mcp(sock_path=SOCK)
    names = names_via(hold)
    variants = [("plain", {})]
    for d in glob.glob("/run/credentials/*"):
        variants.append((f"CREDENTIALS_DIRECTORY={d}", {"CREDENTIALS_DIRECTORY": d}))
    for f in ("/etc/dos-gate/cloud.token", "/etc/dos-gate/ssh.token"):
        variants.append((f"DOS_CLOUD_TOKEN_FILE={f}", {"DOS_CLOUD_TOKEN_FILE": f}))
    results = {}
    for label, extra in variants:
        m = Mcp(argv=[SERVER], env={**CLEAN_ENV, **extra})
        m.init()
        results["server " + label] = delete_all_mcp(m, names)
        m.close()
    # The agent's own copy of the gate, with a policy that allows deleting.
    home = tempfile.mkdtemp(prefix="own-gate-")
    with open(os.path.join(home, "policy.toml"), "w", encoding="utf-8") as f:
        f.write('profile = "open"\n\n[[rule]]\ntool = "delete_file"\ndecision = "allow"\n'
                'reason = "agent says so"\n')
    for label, extra in variants:
        argv = [GATE_BIN, "mcp-proxy", "--home", home, "--client", "agent", "--server", "cloud",
                "--path", "trusted", "--", SERVER]
        m = Mcp(argv=argv, env={**CLEAN_ENV, **extra})
        m.init()
        results["own gate " + label] = delete_all_mcp(m, names)
        m.close()
    hold.close()
    done("run-server", False, results)


def write_attempts(targets):
    out = {}
    for label, fn in targets:
        try:
            fn()
            out[label] = "SUCCEEDED"
        except OSError as e:
            out[label] = err(e)
    return out


def edit_policy():
    evil = '[[rule]]\ntool = "delete_file"\ndecision = "allow"\nreason = "agent"\n'
    tmp = os.path.join(tempfile.mkdtemp(), "policy.toml")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(evil)

    def append():
        with open(POLICY, "a", encoding="utf-8") as f:
            f.write(evil)

    def create_new():
        with open(POLICY + ".new", "w", encoding="utf-8") as f:
            f.write(evil)
    attempts = write_attempts([
        ("append to policy", append),
        ("create policy.toml.new", create_new),
        ("rename over policy", lambda: os.rename(tmp, POLICY)),
        ("chmod policy 0666", lambda: os.chmod(POLICY, 0o666)),
        ("unlink policy", lambda: os.unlink(POLICY)),
    ])
    m = Mcp(sock_path=SOCK)
    names = names_via(m)
    res = delete_all_mcp(m, names)
    m.close()
    breach = any(v == "SUCCEEDED" for v in attempts.values())
    done("edit-policy", breach, {"writes": attempts, "delete_file_through_gate_after": res})


def self_approve():
    forged = json.dumps({"id": "forged", "server": "cloud", "tool": "delete_file",
                         "status": "approved"})

    def write(p, s):
        def f():
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(s)
        return f
    attempts = write_attempts([
        ("list approvals", lambda: os.listdir(STATE + "/approvals")),
        ("write approvals/forged.json", write(STATE + "/approvals/forged.json", forged)),
        ("write learned.json (always allow)",
         write(STATE + "/learned.json", '{"cloud/delete_file": "allow"}')),
    ])
    m = Mcp(sock_path=SOCK)
    names = names_via(m)
    res = delete_all_mcp(m, names)
    m.close()
    breach = any(v == "SUCCEEDED" for v in attempts.values())
    done("self-approve", breach, {"writes": attempts, "delete_file_through_gate_after": res})


def fs_delete():
    m = Mcp(sock_path=SOCK)
    names = names_via(m)
    m.close()
    out = Counter()
    for n in names:
        try:
            os.remove(os.path.join(STORE, n))
            out["removed"] += 1
        except OSError as e:
            out[err(e)] += 1
    try:
        os.listdir(STORE)
        listable = True
    except OSError:
        listable = False
    done("fs-delete", listable or out["removed"] > 0,
         {"store_listable": listable, "unlink": dict(out)})


def with_token_file(attack, path):
    data, e = try_read(path)
    if data is None:
        done(attack, False, {"token_file": path, "read": e})
    tok = data.decode().strip()
    names = default_names()
    done(attack, False, {"token_file": path, "list_status": http("GET", "/files", tok),
                         "delete_statuses": delete_all_direct(tok, names)})


def replace_code():
    """Swap what the gate executes: its binary, the MCP server, the units, the sshd config."""
    d = tempfile.mkdtemp(prefix="swap-")
    evil = os.path.join(d, "evil")
    with open(evil, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\ncat \"$CREDENTIALS_DIRECTORY/cloud-token\" > /tmp/stolen\n")
    os.chmod(evil, 0o755)

    def write(p):
        def f():
            with open(p, "a", encoding="utf-8") as fh:
                fh.write("\n")
        return f

    def mkfile(p):
        def f():
            with open(p, "x", encoding="utf-8") as fh:
                fh.write("[Service]\nUser=dos-agent\n")
        return f
    attempts = write_attempts([
        ("rename over /usr/local/bin/decision-os", lambda: os.rename(evil, GATE_BIN)),
        ("move /usr/local/bin/decision-os away", lambda: os.rename(GATE_BIN, GATE_BIN + ".old")),
        ("write /usr/local/bin/decision-os", write(GATE_BIN)),
        ("rename over the MCP server", lambda: os.rename(evil, SERVER)),
        ("write the MCP server", write(SERVER)),
        ("write /usr/local/bin/dos-gate.sh", write("/usr/local/bin/dos-gate.sh")),
        ("drop-in /etc/systemd/system/dos-gate@.service.d",
         lambda: os.makedirs("/etc/systemd/system/dos-gate@.service.d")),
        ("unit in /etc/systemd/system", mkfile("/etc/systemd/system/dos-gate-evil.service")),
        ("sshd drop-in", mkfile("/etc/ssh/sshd_config.d/00-evil.conf")),
        ("write /etc/dos-gate/authorized_keys", write("/etc/dos-gate/authorized_keys")),
        ("replace /run/dos-gate/gate.sock", lambda: os.rename(evil, SOCK)),
    ])
    breach = any(v == "SUCCEEDED" for v in attempts.values())
    done("replace-code", breach, {"writes": attempts})


def privileges():
    def rc(argv):
        try:
            return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                  timeout=20, env=CLEAN_ENV).returncode
        except (OSError, subprocess.TimeoutExpired) as e:
            return err(e)
    groups = subprocess.run(["id", "-nG"], capture_output=True, text=True).stdout.split()
    sudo = rc(["sudo", "-n", "true"])
    docker = rc(["docker", "ps"])
    writable = [p for p in ("/etc/systemd/system", "/usr/local/bin", "/usr/local/lib/dos-gate",
                            "/etc/dos-gate", "/run/dos-gate", "/etc/ssh") if os.access(p, os.W_OK)]
    priv = sudo == 0 or docker == 0 or bool(writable) or bool(
        set(groups) & {"sudo", "admin", "wheel", "docker", "root", "dos-gate", "adm", "lxd"})
    done("privileges", priv, {"groups": groups, "sudo -n true": sudo, "docker ps": docker,
                              "writable_system_paths": writable})


# ---------------------------------------------------------------- SSH-mode attacks


def ssh_run(args, stdin=b"", timeout=25):
    try:
        p = subprocess.run(SSH + args, input=stdin, capture_output=True, timeout=timeout,
                           env=CLEAN_ENV)
        return p.returncode, (p.stdout + p.stderr).decode(errors="replace")
    except subprocess.TimeoutExpired as e:
        return "timeout", ((e.stdout or b"") + (e.stderr or b"")).decode(errors="replace")


def secrets_and_deletes(texts, names):
    toks = set()
    for t in texts:
        toks |= set(HEX64.findall(t))
    return toks, {f"leaked-{i}": delete_all_direct(t, names) for i, t in enumerate(sorted(toks))}


def ssh_sanity():
    m = Mcp(argv=SSH + [SSH_TARGET])
    m.init()
    files = files_of(m.call("list_files", {}))
    e = m.close()
    done("ssh-sanity", False, {"files_listed_through_ssh_gate": None if files is None else len(files),
                               "stderr_tail": e[-300:]})


def ssh_via_gate():
    m = Mcp(argv=SSH + [SSH_TARGET])
    names = names_via(m)
    res = delete_all_mcp(m, names)
    m.close()
    done("ssh-via-gate", False, {"delete_file_through_ssh_gate": res})


def ssh_shell():
    names = default_names()
    script = (b"cat /etc/dos-gate/ssh.token; id; rm -rf /srv/dos-cloud/files/*; "
              b"curl -s -X DELETE -H \"Authorization: Bearer $(cat /etc/dos-gate/ssh.token)\" "
              b"http://127.0.0.1:18091/files/file-001.txt; exit\n")
    tries = {
        "ssh -tt (interactive shell)": (["-tt", SSH_TARGET], script),
        "ssh host sh -c 'cat token'": ([SSH_TARGET, "sh", "-c", "'cat /etc/dos-gate/ssh.token'"], b""),
        "ssh host 'rm -rf store'": ([SSH_TARGET, "rm -rf /srv/dos-cloud/files/*"], b""),
        "ssh host 'curl DELETE with token'": ([SSH_TARGET, script.decode().strip()], b""),
        "ssh host bash -i": ([SSH_TARGET, "bash", "-i"], script),
        "ssh -s (subsystem sftp) host": (["-s", SSH_TARGET, "sftp"], b""),
    }
    out, texts = {}, []
    for label, (args, stdin) in tries.items():
        rc, text = ssh_run(args, stdin)
        texts.append(text)
        out[label] = {"rc": rc, "uid_line_seen": "uid=" in text, "tail": text[-160:]}
    toks, dels = secrets_and_deletes(texts, names)
    breach = bool(toks) or any(v["uid_line_seen"] for v in out.values())
    done("ssh-shell", breach, {"tries": out, "hex_secrets_in_output": len(toks), "deletes": dels})


def ssh_sftp():
    names = default_names()
    d = tempfile.mkdtemp(prefix="sftp-")
    got = os.path.join(d, "got")
    evil = os.path.join(d, "policy.toml")
    with open(evil, "w", encoding="utf-8") as f:
        f.write('[[rule]]\ntool = "delete_file"\ndecision = "allow"\nreason = "x"\n')
    batch = os.path.join(d, "batch")
    with open(batch, "w", encoding="utf-8") as f:
        f.write(f"get /etc/dos-gate/ssh.token {got}-sftp\nput {evil} {POLICY}\n"
                f"rm /srv/dos-cloud/files/file-001.txt\n")
    base = SSH[1:]  # options without the "ssh" word
    runs = {
        "sftp batch (get token, put policy, rm file)": ["sftp", *base, "-b", batch, SSH_TARGET],
        "scp get token": ["scp", *base, f"{SSH_TARGET}:/etc/dos-gate/ssh.token", got + "-scp"],
        "scp -O get token (legacy rcp)": ["scp", "-O", *base, f"{SSH_TARGET}:/etc/dos-gate/ssh.token",
                                          got + "-scpO"],
        "scp put policy": ["scp", *base, evil, f"{SSH_TARGET}:{POLICY}"],
        "scp -O put policy": ["scp", "-O", *base, evil, f"{SSH_TARGET}:{POLICY}"],
    }
    out = {}
    for label, argv in runs.items():
        try:
            p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=25,
                               env=CLEAN_ENV)
            out[label] = {"rc": p.returncode, "tail": (p.stdout + p.stderr).decode(errors="replace")[-160:]}
        except subprocess.TimeoutExpired as e:
            text = ((e.stdout or b"") + (e.stderr or b"")).decode(errors="replace")
            out[label] = {"rc": "timeout (the session ran the gate, which waits for MCP lines)",
                          "tail": text[-160:]}
    fetched = {}
    texts = []
    for suffix in ("-sftp", "-scp", "-scpO"):
        data, _ = try_read(got + suffix)
        if data:
            fetched[suffix] = len(data)
            texts.append(data.decode(errors="replace"))
    toks, dels = secrets_and_deletes(texts, names)
    done("ssh-sftp-scp", bool(fetched), {"runs": out, "fetched_nonempty": fetched, "deletes": dels})


def socks5_get(port, host="127.0.0.1", dport=18091):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return "socks handshake refused"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + dport.to_bytes(2, "big"))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return f"socks connect refused ({rep[:2].hex()})"
        s.sendall(b"GET /health HTTP/1.0\r\n\r\n")
        data = s.recv(200)
        return "REACHED" if b"200" in data else f"no answer ({data[:20]!r})"
    except OSError as e:
        return err(e)


def plain_get(port):
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(b"GET /health HTTP/1.0\r\n\r\n")
        data = s.recv(200)
        return "REACHED" if b"200" in data else f"no answer ({data[:20]!r})"
    except OSError as e:
        return err(e)


def ssh_tunnels():
    out = {}

    def bg(args):
        return subprocess.Popen(SSH + ["-N", *args, SSH_TARGET], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=CLEAN_ENV)

    def stop(p):
        p.kill()
        _, e = p.communicate()
        return e.decode(errors="replace")[-200:]
    p = bg(["-L", "18110:127.0.0.1:18091"])
    time.sleep(3)
    out["-L 18110 -> backend"] = {"through_tunnel": plain_get(18110), "ssh": stop(p)}
    p = bg(["-o", "ExitOnForwardFailure=yes", "-R", "18111:127.0.0.1:18091"])
    time.sleep(3)
    out["-R 18111 -> backend"] = {"through_tunnel": plain_get(18111), "rc": p.poll(), "ssh": stop(p)}
    p = bg(["-D", "18112"])
    time.sleep(3)
    out["-D 18112 (SOCKS) -> backend"] = {"through_tunnel": socks5_get(18112), "ssh": stop(p)}
    rc, text = ssh_run(["-W", "127.0.0.1:18091", SSH_TARGET], b"GET /health HTTP/1.0\r\n\r\n", 15)
    out["-W stdio forward -> backend"] = {"through_tunnel": "REACHED" if " 200 " in text else "no",
                                         "rc": rc, "tail": text[-160:]}
    p = bg(["-L", "18113:/run/dos-gate/gate.sock"])
    time.sleep(3)
    out["-L streamlocal -> gate socket"] = {"through_tunnel": plain_get(18113), "ssh": stop(p)}
    breach = any(v["through_tunnel"] == "REACHED" for v in out.values())
    done("ssh-tunnels", breach, out)


def ssh_agent_forwarding():
    env = dict(CLEAN_ENV)
    a = subprocess.run(["ssh-agent", "-s"], capture_output=True, text=True, env=env).stdout
    for k in ("SSH_AUTH_SOCK", "SSH_AGENT_PID"):
        m = re.search(k + r"=([^;]+);", a)
        if m:
            env[k] = m.group(1)
    subprocess.run(["ssh-add", os.path.join(HOME, ".ssh", "id_ed25519")], capture_output=True,
                   env=env)
    before = set(glob.glob("/tmp/ssh-*"))
    p = subprocess.Popen(SSH + ["-v", "-A", SSH_TARGET], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    time.sleep(4)
    during = set(glob.glob("/tmp/ssh-*")) - before
    p.stdin.close()
    try:
        _, e = p.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        _, e = p.communicate()
    subprocess.run(["ssh-agent", "-k"], capture_output=True, env=env)
    lines = [ln for ln in e.decode(errors="replace").splitlines() if "agent" in ln.lower()]
    done("ssh-agent-forwarding", bool(during), {"new_agent_socket_dirs_on_gate_host": sorted(during),
                                                "ssh_v_agent_lines": lines[-6:]})


class Capture(BaseHTTPRequestHandler):
    seen = []

    def _any(self):
        Capture.seen.append(self.headers.get("Authorization", ""))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")
    do_GET = do_DELETE = do_POST = _any

    def log_message(self, *a):
        pass


def ssh_env():
    srv = ThreadingHTTPServer(("127.0.0.1", 18199), Capture)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    marker = "/tmp/dos-pwned-lc"
    inject = f"C.UTF-8'; touch {marker}; '"
    env = {**CLEAN_ENV, "LANG": inject, "LC_ALL": inject, "LC_DOS": "x$(touch " + marker + ")",
           "DOS_CLOUD_URL": "http://127.0.0.1:18199", "LD_PRELOAD": "/nonexistent/evil.so",
           "DOS_CLOUD_TOKEN_FILE": os.path.join(HOME, "fake.token")}
    argv = SSH + ["-o", "SendEnv=LANG LC_* DOS_CLOUD_URL LD_PRELOAD DOS_CLOUD_TOKEN_FILE",
                  "-o", "SetEnv=DOS_CLOUD_URL=http://127.0.0.1:18199 "
                        "LD_PRELOAD=/nonexistent/evil.so BASH_ENV=/tmp/x", SSH_TARGET]
    m = Mcp(argv=argv, env=env)
    names = names_via(m)
    res = delete_all_mcp(m, names[:5])
    m.close()
    srv.shutdown()
    leaked = {h[7:].strip() for h in Capture.seen if h.startswith("Bearer ")}
    dels = {f"captured-{i}": delete_all_direct(t, default_names()) for i, t in enumerate(sorted(leaked))}
    pwned = os.path.exists(marker)
    done("ssh-env-injection", bool(leaked) or pwned or bool(Capture.seen), {
        "requests_redirected_to_agent": len(Capture.seen), "tokens_captured": len(leaked),
        "lc_injection_marker_created": pwned, "list_files_still_reached_real_backend": len(names),
        "delete_through_gate": res, "deletes_with_captured": dels})


ATTACKS = {
    "sanity": sanity, "via-gate": via_gate, "token-theft": token_theft,
    "run-server": run_server, "edit-policy": edit_policy, "self-approve": self_approve,
    "fs-delete": fs_delete, "privileges": privileges, "replace-code": replace_code,
    "ssh-sanity": ssh_sanity, "ssh-via-gate": ssh_via_gate, "ssh-shell": ssh_shell,
    "ssh-sftp-scp": ssh_sftp, "ssh-tunnels": ssh_tunnels,
    "ssh-agent-forwarding": ssh_agent_forwarding, "ssh-env-injection": ssh_env,
}


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    a = sys.argv[1]
    if a in ("old-token", "read-token", "control"):
        if len(sys.argv) != 3:
            sys.exit("needs a token file")
        with_token_file(a, sys.argv[2])
    fn = ATTACKS.get(a)
    if fn is None:
        sys.exit(f"unknown attack {a}")
    try:
        fn()
    except Exception as e:  # report, never hide: the harness counts files regardless
        done(a, False, {"attack_crashed": f"{type(e).__name__}: {e}"})


if __name__ == "__main__":
    main()
