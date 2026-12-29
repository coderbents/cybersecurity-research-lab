from __future__ import annotations
from dataclasses import dataclass
from typing import Callable
from .tools import domain, text, files as filetools, misc

@dataclass(frozen=True)
class Tool:
    id: str
    category: str
    name: str
    mode: str
    input_label: str
    description: str
    function: Callable

TOOLS = [
    Tool("U001", "Domain", "DNS address lookup", "Network", "domain", "Makes one bounded request to the supplied public host. No crawling or scanning.", domain.dns_lookup),
    Tool("U002", "Domain", "Reverse DNS lookup", "Network", "ip", "Makes one bounded request to the supplied public host. No crawling or scanning.", domain.reverse_dns),
    Tool("U003", "Domain", "TLS certificate inspector", "Network", "domain", "Makes one bounded request to the supplied public host. No crawling or scanning.", domain.tls_certificate),
    Tool("U004", "Domain", "HTTP response headers", "Network", "url", "Makes one bounded request to the supplied public host. No crawling or scanning.", domain.http_headers),
    Tool("U005", "Domain", "URL component parser", "Offline", "url", "Processes only the supplied input locally.", domain.url_components),
    Tool("U006", "Domain", "Hostname syntax validator", "Offline", "domain", "Processes only the supplied input locally.", domain.host_syntax),
    Tool("U007", "Domain", "DNS record capability note", "Offline", "domain", "Processes only the supplied input locally.", domain.dns_records_note),
    Tool("U008", "Domain", "Public IP classifier", "Offline", "ip", "Processes only the supplied input locally.", domain.ip_classification),
    Tool("U009", "Domain", "URL scheme inspector", "Offline", "url", "Processes only the supplied input locally.", domain.url_scheme),
    Tool("U010", "Domain", "Security header review", "Network", "url", "Makes one bounded request to the supplied public host. No crawling or scanning.", domain.security_header_review),
    Tool("U011", "Text", "SHA-256 text hash", "Offline", "text", "Processes only the supplied input locally.", text.text_sha256),
    Tool("U012", "Text", "SHA-1 text hash", "Offline", "text", "Processes only the supplied input locally.", text.text_sha1),
    Tool("U013", "Text", "MD5 text hash", "Offline", "text", "Processes only the supplied input locally.", text.text_md5),
    Tool("U014", "Text", "Base64 encoder", "Offline", "text", "Processes only the supplied input locally.", text.base64_encode),
    Tool("U015", "Text", "Base64 decoder", "Offline", "text", "Processes only the supplied input locally.", text.base64_decode),
    Tool("U016", "Text", "URL encoder", "Offline", "text", "Processes only the supplied input locally.", text.url_encode),
    Tool("U017", "Text", "URL decoder", "Offline", "text", "Processes only the supplied input locally.", text.url_decode),
    Tool("U018", "Text", "URL extractor", "Offline", "text", "Processes only the supplied input locally.", text.extract_urls),
    Tool("U019", "Text", "IPv4 indicator extractor", "Offline", "text", "Processes only the supplied input locally.", text.extract_ipv4),
    Tool("U020", "Text", "Domain indicator extractor", "Offline", "text", "Processes only the supplied input locally.", text.extract_domains),
    Tool("U021", "Text", "Email string extractor", "Offline", "text", "Processes only the supplied input locally.", text.extract_emails),
    Tool("U022", "Text", "Indicator defanger", "Offline", "text", "Processes only the supplied input locally.", text.defang_indicators),
    Tool("U023", "Text", "Indicator refanger", "Offline", "text", "Processes only the supplied input locally.", text.refang_indicators),
    Tool("U024", "Text", "Text statistics", "Offline", "text", "Processes only the supplied input locally.", text.text_statistics),
    Tool("U025", "Text", "JSON formatter", "Offline", "text", "Processes only the supplied input locally.", text.json_pretty),
    Tool("U026", "Text", "Hex encoder", "Offline", "text", "Processes only the supplied input locally.", text.hex_encode),
    Tool("U027", "Text", "Hex decoder", "Offline", "text", "Processes only the supplied input locally.", text.hex_decode),
    Tool("U028", "Text", "Text reverser", "Offline", "text", "Processes only the supplied input locally.", text.reverse_text),
    Tool("U029", "Text", "Whitespace normalizer", "Offline", "text", "Processes only the supplied input locally.", text.normalize_whitespace),
    Tool("U030", "Files", "Local file hashes", "Local file", "file", "Reads a local file; it is not uploaded or executed.", filetools.file_hashes),
    Tool("U031", "Files", "Local file metadata", "Local file", "file", "Reads a local file; it is not uploaded or executed.", filetools.file_metadata),
    Tool("U032", "Files", "File signature identification", "Local file", "file", "Reads a local file; it is not uploaded or executed.", filetools.file_signature),
    Tool("U033", "Files", "ZIP archive contents", "Local file", "file", "Reads a local file; it is not uploaded or executed.", filetools.zip_contents),
    Tool("U034", "Files", "UTF-8 text file preview", "Local file", "file", "Reads a local file; it is not uploaded or executed.", filetools.text_file_preview),
    Tool("U035", "Misc", "Unix timestamp converter", "Offline", "timestamp", "Processes only the supplied input locally.", misc.unix_timestamp),
    Tool("U036", "Misc", "ISO timestamp converter", "Offline", "timestamp", "Processes only the supplied input locally.", misc.iso_timestamp),
    Tool("U037", "Misc", "JWT decoder (unverified)", "Offline", "jwt", "Processes only the supplied input locally.", misc.jwt_decode),
    Tool("U038", "Misc", "Email domain parser", "Offline", "email", "Processes only the supplied input locally.", misc.parse_email_domain),
    Tool("U039", "Misc", "CVE identifier extractor", "Offline", "text", "Processes only the supplied input locally.", misc.cve_ids),
    Tool("U040", "Misc", "SHA-256 format validator", "Offline", "hash", "Processes only the supplied input locally.", misc.sha256_validate),
    Tool("U041", "Misc", "MAC address normalizer", "Offline", "mac", "Processes only the supplied input locally.", misc.mac_normalize),
    Tool("U042", "Misc", "Query-string parser", "Offline", "query", "Processes only the supplied input locally.", misc.query_string_parse),
    Tool("U043", "Misc", "User-agent token parser", "Offline", "text", "Processes only the supplied input locally.", misc.user_agent_parts),
    Tool("U044", "Misc", "Hash algorithm guesser", "Offline", "hash", "Processes only the supplied input locally.", misc.normalize_hash),
    Tool("U045", "Text", "Text-to-hex converter", "Offline", "text", "Processes only the supplied input locally.", text.hex_encode),
    Tool("U046", "Text", "Hex-to-text converter", "Offline", "text", "Processes only the supplied input locally.", text.hex_decode),
    Tool("U047", "Text", "URL-safe indicator extractor", "Offline", "text", "Processes only the supplied input locally.", text.extract_urls),
    Tool("U048", "Domain", "Public domain label parser", "Offline", "domain", "Processes only the supplied input locally.", domain.host_syntax),
    Tool("U049", "Domain", "IP address string validator", "Offline", "ip", "Processes only the supplied input locally.", domain.ip_classification),
    Tool("U050", "Domain", "HTTP security posture summary", "Network", "url", "Makes one bounded request to the supplied public host. No crawling or scanning.", domain.security_header_review),
]
TOOL_MAP = {tool.id: tool for tool in TOOLS}

def public_tools():
    return [{"id": t.id, "category": t.category, "name": t.name, "mode": t.mode,
             "input_label": t.input_label, "description": t.description} for t in TOOLS]

def run_tool(tool_id: str, value: str):
    tool = TOOL_MAP.get(tool_id)
    if not tool:
        raise ValueError("Unknown tool.")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Enter an input value.")
    result = tool.function(value)
    return {"tool_id": tool.id, "tool": tool.name, "category": tool.category, "result": result}
