#!/usr/bin/env python3
"""SuperV MCP Server (stdio JSON-RPC 2.0, Python 3 standard library only).

Lets AI coding agents (Claude Code, Codex, OpenCode, Cursor, etc.) inspect SuperV's
tunnel status, 50 MB memory footprint, recent traffic, explain why a domain went
DIRECT/PROXY/REJECT, switch nodes/modes, and fetch local proxy environment variables.

Connects exclusively to SuperVMac's loopback control API (127.0.0.1:18891).
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request


SERVER_NAME = "superv-mcp"
SERVER_VERSION = "0.4.0"
PROTOCOL_VERSION = "2024-11-05"

API_HOST = os.environ.get("SUPERV_API_HOST", "127.0.0.1")
API_PORT = int(os.environ.get("SUPERV_API_PORT", "18891"))


TOOLS = [
    {
        "name": "superv_status",
        "description": "Get live SuperV VPN status, active node, routing mode, proxy ports, and PacketTunnel 50 MB memory usage.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "superv_list_nodes",
        "description": "List all configured proxy nodes with protocol badges and measured TCP latency (ms).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "superv_switch_node",
        "description": "Switch the active SuperV outbound proxy node by exact name or substring.",
        "inputSchema": {
            "type": "object",
            "properties": {"node": {"type": "string", "description": "Node name or substring"}},
            "required": ["node"],
            "additionalProperties": False,
        },
    },
    {
        "name": "superv_set_mode",
        "description": "Switch SuperV split-routing mode between rule, global, and direct.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["rule", "global", "direct"],
                    "description": "Target routing mode",
                }
            },
            "required": ["mode"],
            "additionalProperties": False,
        },
    },
    {
        "name": "superv_explain_rule",
        "description": "Explain which routing rule matches a domain or IPv4 address (PROXY, DIRECT, or REJECT) and why.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Domain name or IPv4 address"},
                "port": {"type": "integer", "description": "Target port (default 443)", "default": 443},
            },
            "required": ["host"],
            "additionalProperties": False,
        },
    },
    {
        "name": "superv_recent_traffic",
        "description": "Inspect recent proxied/direct/rejected connections captured by SuperV Traffic Inspector.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Max events to return (1-200)", "default": 30},
                "host": {"type": "string", "description": "Optional substring filter on host", "default": ""},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "superv_proxy_env",
        "description": "Return http_proxy / https_proxy / all_proxy environment variables for local terminal tools.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "superv_connect",
        "description": "Connect SuperV VPN tunnel.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "superv_disconnect",
        "description": "Disconnect SuperV VPN tunnel.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "superv_probe",
        "description": "Run SuperV's in-tunnel connectivity probe and return per-endpoint verification results.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


def call_control_api(method, path, payload=None, host=None, port=None, timeout=15.0):
    api_host = host or API_HOST
    api_port = port or API_PORT
    url = f"http://{api_host}:{api_port}{path}"
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return True, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return False, json.loads(raw)
        except Exception:
            return False, {"ok": False, "error": raw or str(exc)}
    except urllib.error.URLError as exc:
        return False, {
            "ok": False,
            "error": f"SuperV control API unreachable at {api_host}:{api_port}: {exc.reason}",
        }


def execute_tool(name, arguments, host=None, port=None):
    args = arguments or {}
    if name == "superv_status":
        return call_control_api("GET", "/status", host=host, port=port)
    if name == "superv_list_nodes":
        return call_control_api("GET", "/nodes", host=host, port=port)
    if name == "superv_switch_node":
        return call_control_api("POST", "/switch", {"node": args.get("node", "")}, host=host, port=port)
    if name == "superv_set_mode":
        return call_control_api("POST", "/mode", {"mode": args.get("mode", "")}, host=host, port=port)
    if name == "superv_explain_rule":
        qs = urllib.parse.urlencode({"host": args.get("host", ""), "port": args.get("port", 443)})
        return call_control_api("GET", f"/explain?{qs}", host=host, port=port)
    if name == "superv_recent_traffic":
        qs = urllib.parse.urlencode({"limit": args.get("limit", 30), "host": args.get("host", "")})
        return call_control_api("GET", f"/traffic?{qs}", host=host, port=port)
    if name == "superv_proxy_env":
        return call_control_api("GET", "/env", host=host, port=port)
    if name == "superv_connect":
        return call_control_api("POST", "/connect", host=host, port=port)
    if name == "superv_disconnect":
        return call_control_api("POST", "/disconnect", host=host, port=port)
    if name == "superv_probe":
        return call_control_api("POST", "/probe", host=host, port=port, timeout=30.0)
    return False, {"ok": False, "error": f"unknown tool: {name}"}


def handle_rpc(msg, host=None, port=None):
    rpc_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        ok, data = execute_tool(tool_name, tool_args, host=host, port=port)
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False, indent=2)}],
                "isError": not ok,
            },
        }
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main():
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
