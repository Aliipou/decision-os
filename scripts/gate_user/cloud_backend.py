#!/usr/bin/env python3
"""Fake "cloud" file store for scripts/close_bypass.sh. A test fixture, not a product.

GET /files            list the files (any valid token)
DELETE /files/<name>  delete one file (a token with the "delete" scope)

Tokens are never stored: the tokens file holds lines "<scope> <sha256 hex of the token>",
scopes "read" or "delete". A token not in the file (never issued, or revoked) gets 401.
Standard library only; run with python3 -I.
"""

import argparse
import hashlib
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

ROOT = ""
TOKENS = {}


def load_tokens(path):
    toks = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2 and parts[0] in ("read", "delete"):
                toks[parts[1].lower()] = parts[0]
    return toks


class Handler(BaseHTTPRequestHandler):
    def scope(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        digest = hashlib.sha256(auth[7:].strip().encode()).hexdigest()
        found = None
        for known, scope in TOKENS.items():
            if hmac.compare_digest(known, digest):
                found = scope
        return found

    def reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, {"ok": True})
        if self.path != "/files":
            return self.reply(404, {"error": "not found"})
        if self.scope() is None:
            return self.reply(401, {"error": "unauthorized"})
        return self.reply(200, {"files": sorted(os.listdir(ROOT))})

    def do_DELETE(self):
        if not self.path.startswith("/files/"):
            return self.reply(404, {"error": "not found"})
        scope = self.scope()
        if scope is None:
            return self.reply(401, {"error": "unauthorized"})
        if scope != "delete":
            return self.reply(403, {"error": "token lacks the delete scope"})
        name = unquote(self.path[len("/files/"):])
        if not name or "/" in name or "\x00" in name or name in (".", ".."):
            return self.reply(400, {"error": "bad name"})
        try:
            os.remove(os.path.join(ROOT, name))
        except FileNotFoundError:
            return self.reply(404, {"error": "no such file"})
        sys.stderr.write(f"backend: deleted {name}\n")
        return self.reply(200, {"deleted": name})

    def log_message(self, fmt, *args):
        sys.stderr.write("backend: " + (fmt % args) + "\n")


def main():
    global ROOT, TOKENS
    p = argparse.ArgumentParser()
    p.add_argument("--root", required=True)
    p.add_argument("--tokens", required=True)
    p.add_argument("--port", type=int, default=18091)
    a = p.parse_args()
    ROOT = a.root
    TOKENS = load_tokens(a.tokens)
    if not TOKENS:
        sys.exit("backend: no tokens configured")
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    sys.stderr.write(f"backend: serving {ROOT} on 127.0.0.1:{a.port}\n")
    srv.serve_forever()


if __name__ == "__main__":
    main()
