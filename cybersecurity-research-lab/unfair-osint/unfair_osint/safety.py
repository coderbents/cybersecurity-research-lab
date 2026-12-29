"""Input validation and conservative network destination checks."""
from __future__ import annotations
import ipaddress
import re
from urllib.parse import urlsplit

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$")

def normalize_host(value: str) -> str:
    value = value.strip().rstrip(".")
    if not value or any(c.isspace() for c in value) or "/" in value or "@" in value:
        raise ValueError("Enter one hostname or IP address, not a URL, path, or account identifier.")
    try:
        ip = ipaddress.ip_address(value)
        if not ip.is_global:
            raise ValueError("Private, local, reserved, and non-public IP addresses are not supported.")
        return str(ip)
    except ValueError as exc:
        if "not supported" in str(exc):
            raise
    if not HOST_RE.fullmatch(value):
        raise ValueError("That hostname is not valid.")
    if "." not in value and value.lower() != "localhost":
        raise ValueError("Enter a fully qualified public hostname.")
    if value.lower() == "localhost":
        raise ValueError("Localhost is not supported.")
    return value.lower()

def normalize_public_url(value: str) -> str:
    raw = value.strip()
    parts = urlsplit(raw if "://" in raw else "https://" + raw)
    if parts.scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")
    if not parts.hostname or parts.username or parts.password:
        raise ValueError("Provide a public URL without embedded credentials.")
    host = normalize_host(parts.hostname)
    try:
        port = parts.port
    except ValueError:
        raise ValueError("Invalid URL port.")
    if port not in (None, 80, 443):
        raise ValueError("Only standard web ports 80 and 443 are supported.")
    netloc = host if port is None else f"{host}:{port}"
    return parts._replace(netloc=netloc, fragment="").geturl()

def ensure_public_ip(value: str) -> str:
    ip = ipaddress.ip_address(value.strip())
    if not ip.is_global:
        raise ValueError("Only globally routable IP addresses are supported.")
    return str(ip)
