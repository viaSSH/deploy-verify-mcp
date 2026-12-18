# Deploy Verify MCP

An MCP server that verifies a deployment **right after it ships** — the checks a
coding agent should run before declaring "deployed": HTTP status and redirect
chain, TLS certificate expiry, DNS records, security headers, robots.txt and
sitemap, rolled into one PASS / WARN / FAIL verdict.

Zero dependencies (Python 3.10+ standard library only), stdio and
Streamable HTTP transports,
SSRF-guarded (private/loopback/metadata addresses are refused, connections are
pinned to the validated IP, every redirect hop is re-validated).

## Tools

| Tool | What it checks |
|---|---|
| `verify_deploy` | One-call report: URL + TLS + security headers + robots/sitemap + verdict |
| `check_url` | Final status, redirect chain, latency, content type/length, cache headers |
| `check_ssl` | Issuer, SAN coverage, days until expiry, TLS version/cipher |
| `check_dns` | A/AAAA resolution, MX/TXT/CNAME via DNS-over-HTTPS |
| `check_security_headers` | HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy — score + grade A–F |
| `check_robots_sitemap` | robots.txt (declared sitemaps, disallow-all), sitemap reachability + URL count |

## Install / run

```bash
pip install deploy-verify-mcp   # or: pipx install deploy-verify-mcp
deploy-verify-mcp               # stdio MCP server
```

From source:

```bash
git clone https://github.com/viaSSH/deploy-verify-mcp
cd deploy-verify-mcp
python3 -m deploy_verify
```

### Client configuration (Claude Code / Cursor / any MCP client)

```json
{
  "mcpServers": {
    "deploy-verify": {
      "command": "deploy-verify-mcp"
    }
  }
}
```

Then ask your agent: *"Deploy finished — verify https://example.com"* and it
calls `verify_deploy`.

### Hosted / Streamable HTTP

```bash
deploy-verify-mcp-http            # or: deploy-verify-mcp --http
# PORT=8000 HOST=0.0.0.0 by default; endpoint is POST /mcp, GET /healthz
DEPLOY_VERIFY_API_KEY=secret deploy-verify-mcp-http   # require Bearer auth
docker build -t deploy-verify-mcp . && docker run -p 8000:8000 deploy-verify-mcp
```

Stateless: JSON responses, notifications get `202`, no server-initiated SSE
stream (`GET /mcp` → `405`). Browser `Origin` must match `Host`
(DNS-rebinding guard); bodies are capped at 1 MB. Point a remote MCP client
at `https://your-host/mcp` — this is the transport hosted marketplaces
(e.g. MCPize) require. Add the real hosted URL as a `remotes` streamable-http entry in
`server.json` before registry submission.

## Example verdict

```json
{
  "url": "https://example.com",
  "verdict": "WARN",
  "problems": [],
  "warnings": ["Security headers score 17/100"],
  "checks": { "url": {"status": 200, "elapsed_ms": 424}, "ssl": {"days_until_expiry": 71} }
}
```

## Safety

- Only `http`/`https` URLs; embedded credentials rejected.
- Hostnames resolving to private, loopback, link-local (incl. cloud metadata
  169.254.169.254), multicast or reserved addresses are refused.
- Connections are pinned to the validated IP with the original Host header /
  TLS SNI, so DNS rebinding between check and connect does not apply.
- Redirects (max 5) are re-validated hop by hop; response bodies are capped.
- `DEPLOY_VERIFY_ALLOW_PRIVATE=1` disables the SSRF guard for local
  development only — never set it on a hosted deployment.
- `HTTP(S)_PROXY` is honoured via CONNECT for proxied egress environments.

## Pricing (hosted tier plan)

The local stdio server is free and open source (MIT). A hosted version is
planned for agents that cannot run local processes:

- **Free**: 100 verifications/month, all six tools
- **Pro — $9/month**: 5,000 verifications/month, scheduled re-checks with
  expiry alerts (TLS < 30 days), history
- **Team — $29/month**: 50,000/month, multiple domains, webhook alerts

## Development

```bash
python3 -m unittest discover -s tests -v
```

Live smoke tests skip gracefully when the network is unavailable.

## License

MIT
