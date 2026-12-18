"""Core checks. Stdlib only. SSRF-guarded: only public IPs are contacted,
connections are pinned to the validated IP (Host header / TLS SNI keep the
original hostname), redirects are re-validated hop by hop."""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import ssl
import time
import urllib.parse
from datetime import datetime, timezone

USER_AGENT = "deploy-verify-mcp/0.1 (+https://github.com/viaSSH/deploy-verify-mcp)"
MAX_BODY = 512 * 1024
MAX_REDIRECTS = 5


class BlockedError(ValueError):
    pass


def _is_public(ip: str) -> bool:
    # Local development / proxied-egress escape hatch. Never set this on a
    # hosted deployment: it disables the SSRF guard.
    if os.environ.get("DEPLOY_VERIFY_ALLOW_PRIVATE") == "1":
        return True
    addr = ipaddress.ip_address(ip)
    return not (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified
    )


def resolve_public(host: str, port: int) -> list[str]:
    """Resolve host and return IPs, refusing if any answer is non-public."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise BlockedError(f"DNS resolution failed for {host}: {e}") from e
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise BlockedError(f"No DNS records for {host}")
    bad = [ip for ip in ips if not _is_public(ip)]
    if bad:
        raise BlockedError(
            f"Refusing to contact non-public address(es) {bad} for {host} (SSRF guard)")
    return ips


def _parse_url(url: str) -> urllib.parse.ParseResult:
    if "://" not in url:
        url = "https://" + url
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https"):
        raise BlockedError(f"Only http/https URLs are allowed, got scheme {p.scheme!r}")
    if not p.hostname:
        raise BlockedError("URL has no hostname")
    if p.username or p.password:
        raise BlockedError("URLs with embedded credentials are not allowed")
    return p


def _connect(ip: str, port: int, host: str, timeout: float, use_tls: bool):
    """Open a socket to ip:port, honouring HTTP(S)_PROXY via CONNECT when set
    (corporate / sandboxed egress). TLS SNI always uses the original host."""
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") \
        or os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
    if proxy:
        pp = urllib.parse.urlparse(proxy)
        sock = socket.create_connection((pp.hostname, pp.port or 8080), timeout=timeout)
        req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
        if pp.username:
            import base64
            cred = base64.b64encode(
                f"{urllib.parse.unquote(pp.username)}:{urllib.parse.unquote(pp.password or '')}".encode()
            ).decode()
            req += f"Proxy-Authorization: Basic {cred}\r\n"
        req += "\r\n"
        sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise BlockedError("Proxy CONNECT closed unexpectedly")
            buf += chunk
        status_line = buf.split(b"\r\n", 1)[0].decode("latin1")
        if " 200" not in status_line:
            sock.close()
            raise BlockedError(f"Proxy CONNECT failed: {status_line}")
    else:
        sock = socket.create_connection((ip, port), timeout=timeout)
    if use_tls:
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(sock, server_hostname=host)
    return sock


def _fetch(url: str, timeout: float = 10.0, method: str = "GET",
           max_body: int = MAX_BODY, extra_headers: dict | None = None) -> dict:
    """Fetch with SSRF pinning + redirect re-validation. Returns dict with
    status, headers (lowercased), body bytes, final_url, redirect_chain, ms."""
    chain = []
    current = url
    started = time.monotonic()
    for _ in range(MAX_REDIRECTS + 1):
        p = _parse_url(current)
        port = p.port or (443 if p.scheme == "https" else 80)
        ips = resolve_public(p.hostname, port)
        ip = ips[0]
        path = p.path or "/"
        if p.query:
            path += "?" + p.query
        host_header = p.hostname if p.port is None else f"{p.hostname}:{p.port}"
        headers = {"Host": host_header, "User-Agent": USER_AGENT,
                   "Accept": "*/*", "Connection": "close"}
        if extra_headers:
            headers.update(extra_headers)
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.sock = _connect(ip, port, p.hostname, timeout, p.scheme == "https")
        try:
            conn.request(method, path, headers=headers)
            resp = conn.getresponse()
            body = resp.read(max_body + 1) if method != "HEAD" else b""
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            status = resp.status
        finally:
            conn.close()
        chain.append({"url": current, "status": status})
        location = resp_headers.get("location")
        if status in (301, 302, 303, 307, 308) and location:
            current = urllib.parse.urljoin(current, location)
            if status == 303:
                method = "GET"
            continue
        return {
            "status": status,
            "headers": resp_headers,
            "body": body[:max_body],
            "body_truncated": len(body) > max_body,
            "final_url": current,
            "redirect_chain": chain,
            "elapsed_ms": round((time.monotonic() - started) * 1000),
        }
    raise BlockedError(f"Too many redirects (>{MAX_REDIRECTS})")


def check_url(url: str, timeout: float = 10.0) -> dict:
    r = _fetch(url, timeout=timeout)
    h = r["headers"]
    return {
        "url": url,
        "final_url": r["final_url"],
        "status": r["status"],
        "ok": 200 <= r["status"] < 400,
        "redirect_chain": r["redirect_chain"],
        "elapsed_ms": r["elapsed_ms"],
        "content_type": h.get("content-type"),
        "content_length": h.get("content-length"),
        "server": h.get("server"),
        "cache_control": h.get("cache-control"),
        "body_bytes_read": len(r["body"]),
        "body_truncated": r["body_truncated"],
    }


def check_ssl(host_or_url: str, timeout: float = 10.0) -> dict:
    p = _parse_url(host_or_url if "://" in host_or_url or "." in host_or_url
                   else "https://" + host_or_url)
    host = p.hostname
    port = p.port or 443
    ips = resolve_public(host, port)
    started = time.monotonic()
    with _connect(ips[0], port, host, timeout, use_tls=True) as sock:
        cert = sock.getpeercert()
        version = sock.version()
        cipher = sock.cipher()
    not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc)
    not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc)
    days_left = (not_after - datetime.now(timezone.utc)).days
    sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
    issuer = dict(x[0] for x in cert.get("issuer", []))
    return {
        "host": host, "port": port, "ip": ips[0],
        "tls_version": version, "cipher": cipher[0] if cipher else None,
        "issuer": issuer.get("organizationName") or issuer.get("commonName"),
        "subject_alt_names": sans,
        "not_before": not_before.isoformat(), "not_after": not_after.isoformat(),
        "days_until_expiry": days_left,
        "expiring_soon": days_left < 30,
        "hostname_covered": host in sans or any(
            s.startswith("*.") and host.endswith(s[1:]) for s in sans),
        "handshake_ms": round((time.monotonic() - started) * 1000),
    }


def check_dns(host_or_url: str) -> dict:
    p = _parse_url(host_or_url if "://" in host_or_url else "https://" + host_or_url)
    host = p.hostname
    result = {"host": host}
    for family, label in ((socket.AF_INET, "A"), (socket.AF_INET6, "AAAA")):
        try:
            infos = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
            result[label] = sorted({i[4][0] for i in infos})
        except socket.gaierror:
            result[label] = []
    # MX/TXT/CNAME via DNS-over-HTTPS (public resolver, JSON API)
    for rtype in ("MX", "TXT", "CNAME"):
        try:
            r = _fetch(
                f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(host)}&type={rtype}",
                timeout=8.0, extra_headers={"Accept": "application/dns-json"})
            # DoH JSON needs Accept header; fall back gracefully if not JSON
            data = json.loads(r["body"].decode("utf-8", "replace"))
            result[rtype] = [a.get("data") for a in data.get("Answer", [])]
        except Exception:
            result[rtype] = None
    result["resolves"] = bool(result["A"] or result["AAAA"])
    result["all_public"] = all(_is_public(ip) for ip in result["A"] + result["AAAA"])
    return result


SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "Forces HTTPS; prevents downgrade attacks"),
    "content-security-policy": ("CSP", "Mitigates XSS and data injection"),
    "x-content-type-options": ("X-Content-Type-Options", "Prevents MIME sniffing"),
    "x-frame-options": ("X-Frame-Options", "Clickjacking protection (or CSP frame-ancestors)"),
    "referrer-policy": ("Referrer-Policy", "Controls referrer leakage"),
    "permissions-policy": ("Permissions-Policy", "Restricts browser features"),
}


def check_security_headers(url: str, timeout: float = 10.0) -> dict:
    r = _fetch(url, timeout=timeout)
    h = r["headers"]
    present, missing = {}, []
    for name, (label, why) in SECURITY_HEADERS.items():
        if name in h:
            present[label] = h[name]
        elif name == "x-frame-options" and "frame-ancestors" in h.get(
                "content-security-policy", ""):
            present[label] = "via CSP frame-ancestors"
        else:
            missing.append({"header": name, "label": label, "why": why})
    leaks = {k: h[k] for k in ("server", "x-powered-by") if k in h}
    score = round(100 * len(present) / len(SECURITY_HEADERS))
    return {
        "url": url, "final_url": r["final_url"], "status": r["status"],
        "score": score, "grade": "A" if score >= 85 else "B" if score >= 65
        else "C" if score >= 45 else "D" if score >= 25 else "F",
        "present": present, "missing": missing,
        "version_leak_headers": leaks,
        "https": r["final_url"].startswith("https://"),
    }


def check_robots_sitemap(url: str, timeout: float = 10.0) -> dict:
    p = _parse_url(url)
    base = f"{p.scheme}://{p.netloc}"
    out = {"base": base}
    try:
        r = _fetch(base + "/robots.txt", timeout=timeout)
        text = r["body"].decode("utf-8", "replace")
        out["robots"] = {
            "status": r["status"], "exists": r["status"] == 200,
            "sitemaps_declared": [ln.split(":", 1)[1].strip() for ln in text.splitlines()
                                  if ln.lower().startswith("sitemap:")],
            "disallow_all": any(ln.strip().lower() == "disallow: /"
                                for ln in text.splitlines()),
            "bytes": len(r["body"]),
        }
    except Exception as e:
        out["robots"] = {"exists": False, "error": str(e)}
    sitemap_urls = out.get("robots", {}).get("sitemaps_declared") or [base + "/sitemap.xml"]
    out["sitemaps"] = []
    for sm in sitemap_urls[:3]:
        try:
            r = _fetch(sm, timeout=timeout)
            text = r["body"].decode("utf-8", "replace")
            out["sitemaps"].append({
                "url": sm, "status": r["status"], "exists": r["status"] == 200,
                "url_count": text.count("<url>") + text.count("<sitemap>"),
                "is_index": "<sitemapindex" in text, "bytes": len(r["body"]),
            })
        except Exception as e:
            out["sitemaps"].append({"url": sm, "exists": False, "error": str(e)})
    return out


def verify_deploy(url: str, timeout: float = 10.0) -> dict:
    """One-call post-deploy report: URL + SSL + headers + robots/sitemap + verdict."""
    report = {"url": url, "checks": {}, "problems": [], "warnings": []}
    try:
        report["checks"]["url"] = check_url(url, timeout)
        if not report["checks"]["url"]["ok"]:
            report["problems"].append(
                f"HTTP {report['checks']['url']['status']} at {report['checks']['url']['final_url']}")
        if report["checks"]["url"]["elapsed_ms"] > 3000:
            report["warnings"].append(
                f"Slow response: {report['checks']['url']['elapsed_ms']}ms")
    except Exception as e:
        report["problems"].append(f"URL check failed: {e}")
    if _parse_url(url).scheme == "https":
        try:
            report["checks"]["ssl"] = check_ssl(url, timeout)
            if report["checks"]["ssl"]["days_until_expiry"] < 0:
                report["problems"].append("TLS certificate has expired")
            elif report["checks"]["ssl"]["expiring_soon"]:
                report["warnings"].append(
                    f"TLS certificate expires in {report['checks']['ssl']['days_until_expiry']} days")
        except Exception as e:
            report["problems"].append(f"SSL check failed: {e}")
    try:
        report["checks"]["security_headers"] = check_security_headers(url, timeout)
        if report["checks"]["security_headers"]["score"] < 50:
            report["warnings"].append(
                f"Security headers score {report['checks']['security_headers']['score']}/100")
    except Exception as e:
        report["warnings"].append(f"Security header check failed: {e}")
    try:
        report["checks"]["robots_sitemap"] = check_robots_sitemap(url, timeout)
        if not any(s.get("exists") for s in report["checks"]["robots_sitemap"]["sitemaps"]):
            report["warnings"].append("No reachable sitemap found")
    except Exception as e:
        report["warnings"].append(f"robots/sitemap check failed: {e}")
    report["verdict"] = ("FAIL" if report["problems"]
                         else "WARN" if report["warnings"] else "PASS")
    return report
