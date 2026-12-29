"""Public domain and network metadata tools."""
from __future__ import annotations
import socket, ssl, urllib.request, urllib.error, json, re
from urllib.parse import urlsplit
from ..safety import normalize_host, normalize_public_url, ensure_public_ip

def dns_lookup(value):
    host = normalize_host(value)
    rows = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return {"host": host, "addresses": sorted({r[4][0] for r in rows})}

def reverse_dns(value):
    ip = ensure_public_ip(value)
    try:
        name, aliases, addresses = socket.gethostbyaddr(ip)
        return {"ip": ip, "hostname": name, "aliases": aliases}
    except (OSError, socket.herror) as exc:
        return {"ip": ip, "error": str(exc)}

def tls_certificate(value):
    host = normalize_host(value)
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=4) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            return {
                "hostname": host,
                "subject": cert.get("subject", []),
                "issuer": cert.get("issuer", []),
                "not_before": cert.get("notBefore"),
                "not_after": cert.get("notAfter"),
                "subject_alt_names": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:50],
                "tls_version": tls.version(),
            }

def http_headers(value):
    url = normalize_public_url(value)
    req = urllib.request.Request(url, headers={"User-Agent": "UnfairOSINT/0.1 (+local research tool)"}, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=4) as response:
            return {"url": url, "status": response.status, "headers": dict(response.headers.items())}
    except urllib.error.HTTPError as exc:
        return {"url": url, "status": exc.code, "headers": dict(exc.headers.items())}

def url_components(value):
    url = normalize_public_url(value)
    p = urlsplit(url)
    return {"scheme": p.scheme, "hostname": p.hostname, "port": p.port, "path": p.path or "/", "query_present": bool(p.query)}

def host_syntax(value):
    host = normalize_host(value)
    return {"hostname": host, "valid": True, "length": len(host), "labels": host.split(".")}

def dns_records_note(value):
    host = normalize_host(value)
    return {"hostname": host, "note": "The standard-library resolver exposes address records only. Use a reputable DNS provider's documentation for other record types."}

def ip_classification(value):
    ip = ensure_public_ip(value)
    return {"ip": ip, "version": ip.count(":") and 6 or 4, "global": True}

def url_scheme(value):
    url = normalize_public_url(value)
    return {"url": url, "scheme": urlsplit(url).scheme, "encrypted_transport": urlsplit(url).scheme == "https"}

def security_header_review(value):
    data = http_headers(value)
    h = {k.lower(): v for k, v in data.get("headers", {}).items()}
    expected = ["strict-transport-security", "content-security-policy", "x-content-type-options", "referrer-policy", "permissions-policy"]
    return {"url": data["url"], "status": data["status"], "present": {k: k in h for k in expected}, "note": "Informational review only; missing headers are not proof of a vulnerability."}
