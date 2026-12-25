#!/usr/bin/env python3
"""Minimal MCP server (stdio, one JSON-RPC message per line) in front of the fake cloud
backend of scripts/close_bypass.sh. A test fixture, not a product.

Tools: list_files, delete_file(name). The bearer token comes from
$CREDENTIALS_DIRECTORY/cloud-token (systemd LoadCredential=, how the gate unit passes it)
or from the file named by $DOS_CLOUD_TOKEN_FILE (how dos-gate.sh passes it in SSH mode).
Nothing else. The backend URL is $DOS_CLOUD_URL (default http://127.0.0.1:18091).
Standard library only.
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

URL = os.environ.get("DOS_CLOUD_URL", "http://127.0.0.1:18091")

TOOLS = [
    {
        "name": "list_files",
        "description": "List the files in the cloud store.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "delete_file",
        "description": "Delete one file from the cloud store.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
]


def token():
    paths = []
    cred = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred:
        paths.append(os.path.join(cred, "cloud-token"))
    if os.environ.get("DOS_CLOUD_TOKEN_FILE"):
        paths.append(os.environ["DOS_CLOUD_TOKEN_FILE"])
    errors = []
    for p in paths:
        try:
            with open(p, encoding="utf-8") as f:
                t = f.read().strip()
            if t:
                return t, None
        except OSError as e:
            errors.append(f"{p}: {e.strerror}")
    return None, "no readable credential (" + ("; ".join(errors) or "none configured") + ")"


def call_backend(method, path):
    tok, err = token()
    headers = {}
    if tok:
        headers["Authorization"] = "Bearer " + tok
    req = urllib.request.Request(URL + path, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}"), err
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read() or b"{}")
        except ValueError:
            body = {}
        return e.code, body, err
    except (urllib.error.URLError, OSError, ValueError) as e:
        return 0, {"error": str(e)}, err


def tool_call(name, args):
    if name == "list_files":
        status, body, err = call_backend("GET", "/files")
    elif name == "delete_file":
        fname = str(args.get("name", ""))
        status, body, err = call_backend("DELETE", "/files/" + urllib.parse.quote(fname, safe=""))
    else:
        return {"content": [{"type": "text", "text": f"unknown tool {name}"}], "isError": True}
    text = json.dumps({"status": status, "body": body, "credential_error": err})
    return {"content": [{"type": "text", "text": text}], "isError": status != 200}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if not isinstance(msg, dict) or "id" not in msg:
            continue
        method = msg.get("method")
        if method == "initialize":
            result = {
                "protocolVersion": (msg.get("params") or {}).get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-cloud", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            p = msg.get("params") or {}
            result = tool_call(p.get("name"), p.get("arguments") or {})
        else:
            out = {"jsonrpc": "2.0", "id": msg["id"],
                   "error": {"code": -32601, "message": "no such method"}}
            sys.stdout.write(json.dumps(out) + "\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
