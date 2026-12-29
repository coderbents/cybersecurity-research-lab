"""Offline text and indicator parsing utilities."""
import base64, binascii, hashlib, json, re
from urllib.parse import unquote, quote

def text_sha256(value): return {"sha256": hashlib.sha256(value.encode()).hexdigest()}
def text_sha1(value): return {"sha1": hashlib.sha1(value.encode()).hexdigest()}
def text_md5(value): return {"md5": hashlib.md5(value.encode()).hexdigest()}
def base64_encode(value): return {"base64": base64.b64encode(value.encode()).decode()}
def base64_decode(value):
    try: return {"decoded": base64.b64decode(value, validate=True).decode("utf-8", errors="replace")}
    except (binascii.Error, ValueError): raise ValueError("Input is not valid Base64.")
def url_encode(value): return {"encoded": quote(value, safe="")}
def url_decode(value): return {"decoded": unquote(value)}
def extract_urls(value): return {"urls": sorted(set(re.findall(r'https?://[^\\s<>\'"]+', value)))}
def extract_ipv4(value):
    found = re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", value)
    valid = []
    import ipaddress
    for item in found:
        try: valid.append(str(ipaddress.ip_address(item)))
        except ValueError: pass
    return {"ipv4_addresses": sorted(set(valid))}
def extract_domains(value):
    candidates = re.findall(r"(?i)(?<![@\w-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value)
    return {"domains": sorted(set(x.lower() for x in candidates))}
def extract_emails(value):
    return {"email_addresses": sorted(set(re.findall(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", value)))}
def defang_indicators(value):
    return {"defanged": value.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")}
def refang_indicators(value):
    return {"refanged": value.replace("hxxps://", "https://").replace("hxxp://", "http://").replace("[.]", ".")}
def text_statistics(value):
    return {"characters": len(value), "words": len(value.split()), "lines": len(value.splitlines()), "unique_words": len(set(value.lower().split()))}
def json_pretty(value):
    try: return {"formatted": json.dumps(json.loads(value), indent=2, sort_keys=True)}
    except json.JSONDecodeError as exc: raise ValueError(f"Invalid JSON: {exc.msg}")
def hex_encode(value): return {"hex": value.encode().hex()}
def hex_decode(value):
    try: return {"decoded": bytes.fromhex(value).decode("utf-8", errors="replace")}
    except ValueError: raise ValueError("Input is not valid hexadecimal.")
def reverse_text(value): return {"reversed": value[::-1]}
def normalize_whitespace(value): return {"normalized": " ".join(value.split())}
