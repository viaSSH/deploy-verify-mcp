"""MCP server over stdio (JSON-RPC 2.0, newline-delimited).

Implements initialize / ping / tools/list / tools/call per the MCP spec
without external dependencies, so it runs anywhere Python 3.10+ does.
"""
from __future__ import annotations

import json
import sys

from . import __version__, checks

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")

TOOLS = [
    {
        "name": "verify_deploy",
        "description": "One-call post-deploy verification: HTTP status/redirects/latency, "
                       "TLS certificate expiry, security headers, robots.txt and sitemap, "
                       "with a PASS/WARN/FAIL verdict. Call this right after deploying.",
        "inputSchema": {"type": "object", "properties": {
            "url": {"type": "string", "description": "Deployed URL, e.g. https://example.com"},
            "timeout": {"type": "number", "description": "Per-check timeout seconds (default 10)"}},
            "required": ["url"]},
        "fn": checks.verify_deploy,
    },
    {
        "name": "check_url",
        "description": "Check a URL: final status after redirects, redirect chain, latency, "
                       "content type/length, cache headers.",
        "inputSchema": {"type": "object", "properties": {
            "url": {"type": "string"}, "timeout": {"type": "number"}},
            "required": ["url"]},
        "fn": checks.check_url,
    },
    {
        "name": "check_ssl",
        "description": "Check TLS certificate: issuer, SAN coverage, expiry days, TLS version/cipher.",
        "inputSchema": {"type": "object", "properties": {
            "host_or_url": {"type": "string", "description": "Hostname or https URL"},
            "timeout": {"type": "number"}}, "required": ["host_or_url"]},
        "fn": checks.check_ssl,
    },
    {
        "name": "check_dns",
        "description": "Resolve A/AAAA records and look up MX/TXT/CNAME via DNS-over-HTTPS.",
        "inputSchema": {"type": "object", "properties": {
            "host_or_url": {"type": "string"}}, "required": ["host_or_url"]},
        "fn": checks.check_dns,
    },
    {
        "name": "check_security_headers",
        "description": "Score security headers (HSTS, CSP, X-Content-Type-Options, "
                       "X-Frame-Options, Referrer-Policy, Permissions-Policy) with grade A-F.",
        "inputSchema": {"type": "object", "properties": {
            "url": {"type": "string"}, "timeout": {"type": "number"}},
            "required": ["url"]},
        "fn": checks.check_security_headers,
    },
    {
        "name": "check_robots_sitemap",
        "description": "Check robots.txt (declared sitemaps, disallow-all) and sitemap.xml "
                       "reachability and URL count.",
        "inputSchema": {"type": "object", "properties": {
            "url": {"type": "string"}, "timeout": {"type": "number"}},
            "required": ["url"]},
        "fn": checks.check_robots_sitemap,
    },
]
TOOL_MAP = {t["name"]: t for t in TOOLS}


def handle(msg: dict) -> dict | None:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    def result(value):
        return {"jsonrpc": "2.0", "id": msg_id, "result": value}

    def error(code, message):
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": code, "message": message}}

    if method == "initialize":
        requested = params.get("protocolVersion")
        negotiated = (requested if requested in SUPPORTED_PROTOCOL_VERSIONS
                      else SUPPORTED_PROTOCOL_VERSIONS[0])
        return result({
            "protocolVersion": negotiated,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "deploy-verify-mcp", "version": __version__},
        })
    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return result({})
    if method == "tools/list":
        return result({"tools": [{k: t[k] for k in ("name", "description", "inputSchema")}
                                 for t in TOOLS]})
    if method == "tools/call":
        tool = TOOL_MAP.get(params.get("name"))
        if tool is None:
            return error(-32602, f"Unknown tool: {params.get('name')}")
        args = dict(params.get("arguments") or {})
        if "timeout" in args:
            args["timeout"] = max(1.0, min(30.0, float(args["timeout"])))
        try:
            output = tool["fn"](**args)
            return result({
                "content": [{"type": "text",
                             "text": json.dumps(output, indent=2, ensure_ascii=False)}],
                "structuredContent": output,
                "isError": False,
            })
        except Exception as e:  # tool errors are reported, not protocol errors
            return result({
                "content": [{"type": "text", "text": f"Error: {e}"}],
                "isError": True,
            })
    if msg_id is None:
        return None
    return error(-32601, f"Method not found: {method}")


def main() -> None:
    if "--http" in sys.argv[1:]:
        main_http([a for a in sys.argv[1:] if a != "--http"])
        return
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle(msg)
        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()


# --- Streamable HTTP transport (stateless) ---------------------------------
# Single /mcp endpoint: POST JSON-RPC, JSON responses, notifications get
# 202, GET/DELETE get 405 (no server-initiated SSE stream, no sessions).
# This is the shape hosted MCP marketplaces expect; stdio stays default.

import argparse
import hmac
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MAX_BODY_BYTES = 1_000_000


def _origin_allowed(origin: str | None, host: str | None) -> bool:
    """DNS-rebinding guard: a browser Origin must match the Host header."""
    if not origin:
        return True  # non-browser MCP clients send no Origin
    parsed = urlparse(origin)
    return bool(host) and parsed.netloc == host


class McpHttpHandler(BaseHTTPRequestHandler):
    server_version = "deploy-verify-mcp"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep hosted logs clean
        pass

    def _send(self, status: int, body: bytes = b"",
              content_type: str = "application/json") -> None:
        self.send_response(status)
        if body:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload).encode())

    def _rpc_error(self, status: int, code: int, message: str) -> None:
        self._json(status, {"jsonrpc": "2.0", "id": None,
                            "error": {"code": code, "message": message}})

    def do_GET(self) -> None:
        if urlparse(self.path).path in ("/healthz", "/health"):
            self._json(200, {"status": "ok", "server": "deploy-verify-mcp",
                             "version": __version__})
        else:  # no server-initiated SSE stream in stateless mode
            self._send(405)

    def do_DELETE(self) -> None:
        self._send(405)  # stateless: no session to terminate

    def do_POST(self) -> None:
        if urlparse(self.path).path not in ("/mcp", "/"):
            self._rpc_error(404, -32601, "Not found; POST to /mcp")
            return
        if not _origin_allowed(self.headers.get("Origin"),
                               self.headers.get("Host")):
            self._rpc_error(403, -32000, "Origin not allowed")
            return
        api_key = os.environ.get("DEPLOY_VERIFY_API_KEY")
        if api_key:
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth, f"Bearer {api_key}"):
                self._rpc_error(401, -32001, "Missing or invalid API key")
                return
        version = self.headers.get("MCP-Protocol-Version")
        if version and version not in SUPPORTED_PROTOCOL_VERSIONS:
            self._rpc_error(400, -32600,
                            f"Unsupported MCP-Protocol-Version: {version}")
            return
        if "application/json" not in self.headers.get("Content-Type", ""):
            self._rpc_error(415, -32600, "Content-Type must be application/json")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY_BYTES:
            self._rpc_error(400, -32600, "Invalid or oversized body")
            return
        try:
            msg = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._rpc_error(400, -32700, "Parse error")
            return
        if not isinstance(msg, dict):
            self._rpc_error(400, -32600, "Expected a single JSON-RPC message")
            return
        response = handle(msg)
        if response is None:  # notification / response: accepted, no body
            self._send(202)
        else:
            self._json(200, response)


def serve_http(host: str, port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), McpHttpHandler)


def main_http(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="deploy-verify-mcp-http")
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int,
                        default=int(os.environ.get("PORT", "8000")))
    args = parser.parse_args(argv)
    server = serve_http(args.host, args.port)
    print(f"deploy-verify-mcp {__version__} listening on "
          f"http://{args.host}:{args.port}/mcp", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
