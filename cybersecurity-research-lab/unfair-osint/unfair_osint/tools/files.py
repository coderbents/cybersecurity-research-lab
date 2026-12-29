"""Local file analysis. Files are read only; no upload or execution."""
from pathlib import Path
import hashlib, mimetypes, os, struct, zipfile

def file_hashes(value):
    p = Path(value).expanduser()
    if not p.is_file(): raise ValueError("Choose an existing file.")
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            for item in h.values(): item.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}
def file_metadata(value):
    p = Path(value).expanduser()
    if not p.is_file(): raise ValueError("Choose an existing file.")
    st = p.stat()
    return {"name": p.name, "suffix": p.suffix.lower(), "size_bytes": st.st_size, "mime_guess": mimetypes.guess_type(p.name)[0], "modified_time": st.st_mtime}
def file_signature(value):
    p = Path(value).expanduser()
    if not p.is_file(): raise ValueError("Choose an existing file.")
    head = p.read_bytes()[:16]
    signatures = {b"\x89PNG\r\n\x1a\n": "PNG", b"\xff\xd8\xff": "JPEG", b"GIF87a": "GIF", b"GIF89a": "GIF", b"%PDF-": "PDF", b"PK\x03\x04": "ZIP"}
    found = next((name for sig, name in signatures.items() if head.startswith(sig)), "Unknown")
    return {"detected_type": found, "header_hex": head.hex()}
def zip_contents(value):
    p = Path(value).expanduser()
    if not p.is_file() or not zipfile.is_zipfile(p): raise ValueError("Choose a valid ZIP archive.")
    with zipfile.ZipFile(p) as z:
        return {"entries": [{"name": i.filename, "size": i.file_size, "compressed_size": i.compress_size} for i in z.infolist()[:200]], "truncated": len(z.infolist()) > 200}
def text_file_preview(value):
    p = Path(value).expanduser()
    if not p.is_file(): raise ValueError("Choose an existing file.")
    if p.stat().st_size > 1024 * 1024: raise ValueError("Preview is limited to files under 1 MB.")
    try: content = p.read_text(encoding="utf-8")
    except UnicodeDecodeError: raise ValueError("This file is not valid UTF-8 text.")
    return {"preview": content[:12000], "truncated": len(content) > 12000}
