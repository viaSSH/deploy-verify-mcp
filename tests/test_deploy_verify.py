import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deploy_verify import checks
from deploy_verify.server import handle


class SsrfGuardTest(unittest.TestCase):
    def test_loopback_blocked(self):
        with self.assertRaises(checks.BlockedError):
            checks.check_url("http://127.0.0.1:8080/")

    def test_private_ip_blocked(self):
        with self.assertRaises(checks.BlockedError):
            checks.check_url("http://192.168.1.1/")

    def test_metadata_ip_blocked(self):
        with self.assertRaises(checks.BlockedError):
            checks.check_url("http://169.254.169.254/latest/meta-data/")

    def test_bad_scheme_blocked(self):
        with self.assertRaises(checks.BlockedError):
            checks.check_url("file:///etc/passwd")

    def test_credentials_blocked(self):
        with self.assertRaises(checks.BlockedError):
            checks.check_url("https://user:pass@example.com/")


class ProtocolTest(unittest.TestCase):
    def test_initialize(self):
        r = handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(r["result"]["serverInfo"]["name"], "deploy-verify-mcp")

    def test_tools_list(self):
        r = handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in r["result"]["tools"]]
        self.assertEqual(names, ["verify_deploy", "check_url", "check_ssl",
                                 "check_dns", "check_security_headers",
                                 "check_robots_sitemap"])

    def test_unknown_tool(self):
        r = handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "nope", "arguments": {}}})
        self.assertIn("error", r)

    def test_tool_error_is_reported_not_raised(self):
        r = handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "check_url",
                               "arguments": {"url": "http://127.0.0.1/"}}})
        self.assertTrue(r["result"]["isError"])


class LiveSmokeTest(unittest.TestCase):
    """Public-internet smoke tests; skipped gracefully when offline."""

    def _live(self, fn, *args):
        try:
            return fn(*args)
        except Exception as e:
            self.skipTest(f"network unavailable in this environment: {e}")

    def test_check_url_example(self):
        r = self._live(checks.check_url, "https://example.com")
        self.assertEqual(r["status"], 200)
        self.assertTrue(r["ok"])

    def test_check_ssl_example(self):
        r = self._live(checks.check_ssl, "example.com")
        self.assertTrue(r["hostname_covered"])
        self.assertGreater(r["days_until_expiry"], 0)

    def test_verify_deploy(self):
        r = self._live(checks.verify_deploy, "https://example.com")
        if "url" not in r["checks"]:
            self.skipTest(f"network unavailable: {r['problems']}")
        self.assertIn(r["verdict"], ("PASS", "WARN", "FAIL"))


class StdioTest(unittest.TestCase):
    def test_stdio_roundtrip(self):
        root = Path(__file__).resolve().parents[1]
        proc = subprocess.run(
            [sys.executable, "-m", "deploy_verify"],
            input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                              "params": {}}) + "\n" +
                  json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n",
            capture_output=True, text=True, timeout=30, cwd=root)
        lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(len(lines[1]["result"]["tools"]), 6)


if __name__ == "__main__":
    unittest.main()


class HttpTransportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import os
        import threading
        os.environ["DEPLOY_VERIFY_API_KEY"] = "test-key"
        from deploy_verify.server import serve_http
        cls.server = serve_http("127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        import os
        cls.server.shutdown()
        os.environ.pop("DEPLOY_VERIFY_API_KEY", None)

    def _post(self, payload, headers=None):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        body = payload if isinstance(payload, str) else json.dumps(payload)
        hdrs = {"Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Authorization": "Bearer test-key"}
        hdrs.update(headers or {})
        conn.request("POST", "/mcp", body, hdrs)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data

    def test_initialize_and_tools_list(self):
        status, data = self._post({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                   "params": {"protocolVersion": "2025-03-26"}})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["result"]["protocolVersion"], "2025-03-26")
        status, data = self._post({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(len(json.loads(data)["result"]["tools"]), 6)

    def test_notification_gets_202(self):
        status, data = self._post({"jsonrpc": "2.0",
                                   "method": "notifications/initialized"})
        self.assertEqual((status, data), (202, b""))

    def test_auth_and_origin_guards(self):
        status, _ = self._post({"jsonrpc": "2.0", "id": 1, "method": "ping"},
                               {"Authorization": "Bearer wrong"})
        self.assertEqual(status, 401)
        status, _ = self._post({"jsonrpc": "2.0", "id": 1, "method": "ping"},
                               {"Origin": "https://evil.example"})
        self.assertEqual(status, 403)

    def test_health_and_get_mcp_405(self):
        import http.client
        for path, expected in (("/healthz", 200), ("/mcp", 405)):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            conn.request("GET", path)
            self.assertEqual(conn.getresponse().status, expected)
            conn.close()
