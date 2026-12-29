import http.server
import json
import os
import subprocess
import sys
import threading
import unittest
import urllib.parse


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI_PATH = os.path.join(REPO_ROOT, "scripts", "superv-cli")
MCP_PATH = os.path.join(REPO_ROOT, "scripts", "superv-mcp.py")


class MockSuperVState:
    def __init__(self):
        self.connected = True
        self.mode = "rule"
        self.selected = "Tokyo-Trojan"
        self.nodes = [
            {"id": "Tokyo-Trojan", "name": "Tokyo-Trojan", "type": "trojan", "protocol": "Trojan", "server": "jp.example.com", "port": 443, "latency_ms": 48},
            {"id": "SG-VLESS", "name": "SG-VLESS", "type": "vless", "protocol": "VLESS+TLS", "server": "sg.example.com", "port": 443, "latency_ms": 82},
        ]


def make_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send_json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/status":
                self._send_json(200, {
                    "ok": True,
                    "status": "已连接" if state.connected else "已断开",
                    "connected": state.connected,
                    "routing_mode": state.mode,
                    "selected_node": state.selected,
                    "selected_protocol": "Trojan",
                    "http_proxy": "http://127.0.0.1:18888",
                    "socks5_proxy": "socks5://127.0.0.1:18889",
                    "memory_mb": 14.2,
                    "peak_memory_mb": 18.6,
                    "active_streams": 5,
                })
            elif parsed.path == "/nodes":
                nodes = [dict(n, selected=(n["id"] == state.selected)) for n in state.nodes]
                self._send_json(200, {"ok": True, "selected_node": state.selected, "nodes": nodes})
            elif parsed.path == "/explain":
                host = qs.get("host", [""])[0]
                port = int(qs.get("port", ["443"])[0])
                action = "DIRECT" if host.endswith(".local") or host == "localhost" else "PROXY"
                self._send_json(200, {
                    "ok": True,
                    "host": host,
                    "port": port,
                    "mode": state.mode,
                    "action": action,
                    "matched_rule": "DOMAIN-SUFFIX,local,DIRECT" if action == "DIRECT" else "FINAL,PROXY",
                    "source": "builtin" if action == "DIRECT" else "default",
                })
            elif parsed.path == "/traffic":
                self._send_json(200, {
                    "ok": True,
                    "count": 1,
                    "events": [{
                        "time": "2026-04-01T10:00:00Z",
                        "host": "api.openai.com",
                        "port": 443,
                        "method": "CONNECT",
                        "action": "PROXY",
                        "rule": "DOMAIN-SUFFIX,openai.com,PROXY",
                        "plane": "L7",
                    }],
                })
            elif parsed.path == "/env":
                self._send_json(200, {
                    "ok": True,
                    "export": "export http_proxy=http://127.0.0.1:18888 https_proxy=http://127.0.0.1:18888 all_proxy=socks5://127.0.0.1:18889",
                })
            else:
                self._send_json(404, {"ok": False, "error": "not found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            body = json.loads(raw.decode("utf-8")) if raw else {}
            if self.path == "/mode":
                state.mode = body["mode"]
                self._send_json(200, {"ok": True, "routing_mode": state.mode})
            elif self.path == "/switch":
                needle = body["node"].lower()
                match = next((n for n in state.nodes if needle in n["name"].lower()), None)
                if not match:
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                state.selected = match["id"]
                self._send_json(200, {"ok": True, "selected_node": match["name"]})
            elif self.path == "/disconnect":
                state.connected = False
                self._send_json(200, {"ok": True, "status": "已断开"})
            elif self.path == "/connect":
                state.connected = True
                self._send_json(200, {"ok": True, "status": "已连接"})
            else:
                self._send_json(404, {"ok": False, "error": "not found"})

    return Handler


class SuperVCLIMCPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.state = MockSuperVState()
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.state))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.state.connected = True
        self.state.mode = "rule"
        self.state.selected = "Tokyo-Trojan"

    def _run_cli(self, *args):
        return subprocess.run(
            [sys.executable, "-E", "-S", CLI_PATH, "--port", str(self.port), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_status_and_memory(self):
        r = self._run_cli("status")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("14.2 MB / 50.0 MB", r.stdout)
        self.assertIn("Tokyo-Trojan", r.stdout)

    def test_cli_mode_switch_explain_env(self):
        r = self._run_cli("mode", "global", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["routing_mode"], "global")

        r = self._run_cli("switch", "SG", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["selected_node"], "SG-VLESS")

        r = self._run_cli("explain", "dev.local", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["action"], "DIRECT")

        r = self._run_cli("env")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("http_proxy=http://127.0.0.1:18888", r.stdout)

    def test_mcp_stdio_roundtrip(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "superv_status", "arguments": {}}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "superv_explain_rule", "arguments": {"host": "api.openai.com", "port": 443}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "superv_recent_traffic", "arguments": {"limit": 5}},
            },
        ]
        env = dict(os.environ)
        env["SUPERV_API_PORT"] = str(self.port)
        proc = subprocess.run(
            [sys.executable, "-E", "-S", MCP_PATH],
            input="\n".join(json.dumps(req) for req in requests) + "\n",
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.strip().splitlines()]
        self.assertEqual(len(responses), 5)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "superv-mcp")
        tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertIn("superv_explain_rule", tool_names)
        self.assertIn("superv_status", tool_names)
        status_payload = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertEqual(status_payload["memory_mb"], 14.2)
        explain_payload = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertEqual(explain_payload["action"], "PROXY")
        traffic_payload = json.loads(responses[4]["result"]["content"][0]["text"])
        self.assertEqual(traffic_payload["events"][0]["host"], "api.openai.com")


if __name__ == "__main__":
    unittest.main()
