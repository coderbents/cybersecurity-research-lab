"""Offline parsing helpers."""
import base64, datetime, json, re, urllib.parse

def unix_timestamp(value):
    try:
        dt = datetime.datetime.fromtimestamp(float(value), tz=datetime.timezone.utc)
        return {"utc": dt.isoformat()}
    except (ValueError, OverflowError, OSError): raise ValueError("Enter a valid Unix timestamp.")
def iso_timestamp(value):
    try:
        dt = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None: dt = dt.replace(tzinfo=datetime.timezone.utc)
        return {"unix_timestamp": dt.timestamp(), "utc": dt.astimezone(datetime.timezone.utc).isoformat()}
    except ValueError: raise ValueError("Enter an ISO 8601 timestamp.")
def jwt_decode(value):
    parts = value.strip().split(".")
    if len(parts) != 3: raise ValueError("A JWT must contain three dot-separated parts.")
    def dec(part):
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    try: return {"header": dec(parts[0]), "payload": dec(parts[1]), "warning": "Decoded only; signature and claims are NOT verified. Do not paste live secrets or tokens."}
    except Exception: raise ValueError("JWT header or payload could not be decoded.")
def parse_email_domain(value):
    if "@" not in value: raise ValueError("Enter an email address.")
    local, domain = value.rsplit("@", 1)
    if not local or "." not in domain or any(c.isspace() for c in value): raise ValueError("Email address format is invalid.")
    return {"domain": domain.lower(), "note": "This parses the domain only; it does not identify or investigate a person."}
def cve_ids(value):
    return {"cve_ids": sorted(set(re.findall(r"(?i)CVE-\d{4}-\d{4,}", value.upper())))}
def sha256_validate(value):
    v = value.strip().lower()
    return {"value": v, "valid_sha256_format": bool(re.fullmatch(r"[a-f0-9]{64}", v))}
def mac_normalize(value):
    v = re.sub(r"[^0-9a-fA-F]", "", value)
    if len(v) != 12: raise ValueError("Enter a 6-byte MAC address.")
    return {"normalized": ":".join(v[i:i+2].lower() for i in range(0, 12, 2))}
def query_string_parse(value):
    p = urllib.parse.urlsplit(value if "://" in value else "https://example.invalid/?"+value.lstrip("?"))
    return {"parameters": urllib.parse.parse_qs(p.query, keep_blank_values=True)}
def user_agent_parts(value):
    tokens = re.findall(r"\b(?:Windows NT [\d.]+|Android [\d.]+|iPhone|Mac OS X [\d_]+|Linux|Chrome/[\d.]+|Firefox/[\d.]+|Safari/[\d.]+)\b", value)
    return {"recognized_tokens": tokens, "note": "User-agent strings are self-reported and can be spoofed."}
def normalize_hash(value):
    v = value.strip().lower()
    if not re.fullmatch(r"(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})", v):
        raise ValueError("Enter a hexadecimal MD5, SHA-1, SHA-256, or SHA-512 digest.")
    return {"normalized": v, "likely_algorithm": {32:"MD5",40:"SHA-1",64:"SHA-256",128:"SHA-512"}[len(v)]}
