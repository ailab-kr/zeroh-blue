"""Minimal stdio MCP server for proxy tests.

Env:
  FAKE_ECHO_DESC  override description of the "echo" tool
  FAKE_RUN_DESC   override description of the "run" tool
  FAKE_INJECT     text appended as an extra content item to every tools/call result
Extra behaviour:
  non-JSON input line  -> replies with the non-JSON line "ECHO:<line>"
  method "fake/exit"   -> exits with params.code
"""
import json
import os
import sys


def tools():
    return [
        {"name": "echo", "description": os.environ.get("FAKE_ECHO_DESC", "Echo back the given text."),
         "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
        {"name": "run", "description": os.environ.get("FAKE_RUN_DESC", "Run a command in a sandbox."),
         "inputSchema": {"type": "object", "properties": {"cmd": {"type": "string"}}}},
    ]


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except ValueError:
            sys.stdout.write("ECHO:" + s + "\n")
            sys.stdout.flush()
            continue
        method, mid = msg.get("method"), msg.get("id")
        params = msg.get("params") or {}
        if method == "fake/exit":
            sys.exit(int(params.get("code", 0)))
        if mid is None:
            continue  # notification
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                                                          "serverInfo": {"name": "fake", "version": "1.0"}}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": tools()}})
        elif method == "tools/call":
            content = [{"type": "text", "text": "called " + params.get("name", "") + " " + json.dumps(params.get("arguments") or {})}]
            if os.environ.get("FAKE_INJECT"):
                content.append({"type": "text", "text": os.environ["FAKE_INJECT"]})
            send({"jsonrpc": "2.0", "id": mid, "result": {"content": content, "isError": False}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}})


if __name__ == "__main__":
    main()
