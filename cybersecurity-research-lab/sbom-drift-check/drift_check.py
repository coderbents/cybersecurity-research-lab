#!/usr/bin/env python3
"""sbom-drift-check: offline SBOM quality & manifest drift checker.

Double-click this file to run the bundled drifted example and generate
report.html. Or use it as a CLI:

    python drift_check.py --manifest MANIFEST --sbom SBOM
        [--json-out PATH] [--html-out PATH] [--fail-on-drift] [--quiet]
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

__version__ = "0.1.0"

NAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")


def normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


@dataclass(frozen=True)
class Dependency:
    name: str
    version: Optional[str] = None
    source: str = ""

    @property
    def key(self) -> str:
        return normalize_name(self.name)


@dataclass
class DriftItem:
    kind: str
    name: str
    manifest_version: Optional[str] = None
    sbom_version: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "manifest_version": self.manifest_version,
            "sbom_version": self.sbom_version,
        }


@dataclass
class DriftReport:
    manifest_path: str
    sbom_path: str
    manifest_count: int
    sbom_count: int
    matched: int
    items: List[DriftItem] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def manifest_only(self) -> List[DriftItem]:
        return [i for i in self.items if i.kind == "manifest_only"]

    @property
    def sbom_only(self) -> List[DriftItem]:
        return [i for i in self.items if i.kind == "sbom_only"]

    @property
    def version_mismatch(self) -> List[DriftItem]:
        return [i for i in self.items if i.kind == "version_mismatch"]

    @property
    def total_drift(self) -> int:
        return len(self.items)

    @property
    def has_drift(self) -> bool:
        return bool(self.items)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "sbom-drift-check",
            "version": __version__,
            "manifest_path": self.manifest_path,
            "sbom_path": self.sbom_path,
            "summary": {
                "manifest_count": self.manifest_count,
                "sbom_count": self.sbom_count,
                "matched": self.matched,
                "manifest_only": len(self.manifest_only),
                "sbom_only": len(self.sbom_only),
                "version_mismatch": len(self.version_mismatch),
                "total_drift": self.total_drift,
            },
            "items": [i.to_dict() for i in self.items],
            "warnings": list(self.warnings),
        }


class DriftCheckError(Exception):
    pass


_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")
_PIN_RE = re.compile(r"^\s*(?:===|==)\s*([^\s,;#]+)")


def _strip_requirement_comment(line: str) -> str:
    out = []
    for idx, ch in enumerate(line):
        if ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            if "@" in line[:idx] and "://" in line[:idx]:
                out.append(ch)
                continue
            break
        out.append(ch)
    return "".join(out)


def parse_requirements(text: str, source: str = "requirements.txt") -> List[Dependency]:
    deps: Dict[str, Dependency] = {}
    logical_lines: List[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        logical_lines.append(buf)
        buf = ""
    if buf:
        logical_lines.append(buf)
    for raw in logical_lines:
        line = _strip_requirement_comment(raw).strip()
        if not line:
            continue
        if line.startswith(("-r ", "-c ", "--requirement", "--constraint")):
            continue
        if line.startswith("-"):
            continue
        core = line.split(";", 1)[0].strip()
        if " @ " in core:
            name_part = core.split(" @ ", 1)[0].strip()
            m = _REQ_NAME_RE.match(name_part)
            if not m:
                continue
            deps[normalize_name(m.group(1))] = Dependency(
                name=m.group(1), version=None, source=source
            )
            continue
        m_name = _REQ_NAME_RE.match(core)
        if not m_name:
            continue
        name = m_name.group(1)
        rest = re.sub(r"^\s*\[[^\]]*\]", "", core[m_name.end():])
        version: Optional[str] = None
        m_pin = _PIN_RE.match(rest)
        if m_pin:
            version = (
                m_pin.group(1).rstrip(".*")
                if m_pin.group(1).endswith(".*")
                else m_pin.group(1)
            )
        deps[normalize_name(name)] = Dependency(name=name, version=version, source=source)
    return list(deps.values())


def _toml_load(text: str) -> Dict[str, Any]:
    try:
        import tomllib  # type: ignore

        return tomllib.loads(text)
    except ImportError:
        pass
    try:
        import tomli  # type: ignore

        return tomli.loads(text)
    except ImportError as exc:
        raise DriftCheckError(
            "pyproject.toml parsing requires Python 3.11+ or the 'tomli' package."
        ) from exc


def _extract_poetry_pin(spec: str) -> Optional[str]:
    spec = spec.strip()
    if spec.startswith("=="):
        return spec[2:].strip()
    if spec.startswith("="):
        return spec[1:].strip()
    if spec.startswith("^") or spec.startswith("~"):
        return None
    if re.fullmatch(r"\d+(\.\d+)*", spec):
        return spec
    return None


def parse_pyproject(text: str, source: str = "pyproject.toml") -> List[Dependency]:
    try:
        data = _toml_load(text)
    except DriftCheckError:
        raise
    except Exception as exc:
        raise DriftCheckError(f"Malformed TOML in {source}: {exc}") from exc
    deps: Dict[str, Dependency] = {}
    project = data.get("project", {}) if isinstance(data, dict) else {}
    if isinstance(project, dict):
        for spec in project.get("dependencies", []) or []:
            if isinstance(spec, str):
                for d in parse_requirements(spec, source=source):
                    deps[d.key] = d
        opt = project.get("optional-dependencies", {}) or {}
        if isinstance(opt, dict):
            for specs in opt.values():
                for spec in specs or []:
                    if isinstance(spec, str):
                        for d in parse_requirements(spec, source=source):
                            deps.setdefault(d.key, d)
    tool = data.get("tool", {}) if isinstance(data, dict) else {}
    poetry = tool.get("poetry", {}) if isinstance(tool, dict) else {}
    if isinstance(poetry, dict):
        for section in ("dependencies", "dev-dependencies"):
            table = poetry.get(section, {}) or {}
            if not isinstance(table, dict):
                continue
            for name, value in table.items():
                if normalize_name(name) == "python":
                    continue
                version: Optional[str] = None
                if isinstance(value, str):
                    version = _extract_poetry_pin(value)
                elif isinstance(value, dict) and isinstance(value.get("version"), str):
                    version = _extract_poetry_pin(value["version"])
                deps.setdefault(
                    normalize_name(name),
                    Dependency(name=name, version=version, source=source),
                )
    return list(deps.values())


def detect_manifest_format(path: Path, text: str) -> str:
    if path.suffix.lower() == ".toml" or path.name.lower() == "pyproject.toml":
        return "pyproject"
    if path.suffix.lower() == ".txt" or "requirements" in path.name.lower():
        return "requirements"
    if text.lstrip().startswith("[") and "=" in text:
        return "pyproject"
    return "requirements"


def load_manifest(path: Path) -> Tuple[List[Dependency], List[str]]:
    warnings: List[str] = []
    if not path.exists():
        raise DriftCheckError(f"Manifest file not found: {path}")
    if not path.is_file():
        raise DriftCheckError(f"Manifest path is not a file: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DriftCheckError(f"Cannot read manifest {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise DriftCheckError(f"Manifest {path} is not valid UTF-8: {exc}") from exc
    if detect_manifest_format(path, text) == "pyproject":
        deps = parse_pyproject(text, source=str(path))
    else:
        deps = parse_requirements(text, source=str(path))
    if not deps:
        warnings.append(f"No dependencies found in manifest {path}")
    return deps, warnings


def _parse_cyclonedx(data: Dict[str, Any], source: str) -> List[Dependency]:
    comps = data.get("components")
    if not isinstance(comps, list):
        return []
    deps: Dict[str, Dependency] = {}
    for comp in comps:
        if not isinstance(comp, dict):
            continue
        name = comp.get("name")
        if not isinstance(name, str) or not NAME_RE.match(name.strip()):
            continue
        v = comp.get("version")
        version = v.strip() if isinstance(v, str) and v.strip() else None
        deps[normalize_name(name)] = Dependency(
            name=name.strip(), version=version, source=source
        )
    return list(deps.values())


def _parse_spdx(data: Dict[str, Any], source: str) -> List[Dependency]:
    pkgs = data.get("packages")
    if not isinstance(pkgs, list):
        return []
    deps: Dict[str, Dependency] = {}
    for pkg in pkgs:
        if not isinstance(pkg, dict):
            continue
        name = pkg.get("name")
        if not isinstance(name, str) or not NAME_RE.match(name.strip()):
            continue
        vi = pkg.get("versionInfo")
        version = vi.strip() if isinstance(vi, str) and vi.strip() else None
        deps[normalize_name(name)] = Dependency(
            name=name.strip(), version=version, source=source
        )
    return list(deps.values())


def _parse_dependency_map(data: Dict[str, Any], source: str) -> List[Dependency]:
    deps_map = data.get("dependencies")
    if not isinstance(deps_map, dict):
        return []
    deps: Dict[str, Dependency] = {}
    for name, value in deps_map.items():
        if not isinstance(name, str) or not NAME_RE.match(name.strip()):
            continue
        version: Optional[str] = None
        if isinstance(value, str):
            version = value.strip() or None
        elif isinstance(value, dict) and isinstance(value.get("version"), str):
            version = value["version"].strip() or None
        deps[normalize_name(name)] = Dependency(
            name=name.strip(), version=version, source=source
        )
    return list(deps.values())


def parse_sbom_data(data: Any, source: str = "<sbom>") -> Tuple[List[Dependency], List[str]]:
    warnings: List[str] = []
    if not isinstance(data, dict):
        raise DriftCheckError(f"SBOM {source} must be a JSON object at top level.")
    if isinstance(data.get("components"), list):
        deps = _parse_cyclonedx(data, source)
        if deps:
            return deps, warnings
    if isinstance(data.get("packages"), list):
        deps = _parse_spdx(data, source)
        if deps:
            return deps, warnings
    if isinstance(data.get("dependencies"), dict):
        deps = _parse_dependency_map(data, source)
        if deps:
            return deps, warnings
    warnings.append(
        f"No recognized inventory (components/packages/dependencies) found in SBOM {source}."
    )
    return [], warnings


def load_sbom(path: Path) -> Tuple[List[Dependency], List[str]]:
    if not path.exists():
        raise DriftCheckError(f"SBOM file not found: {path}")
    if not path.is_file():
        raise DriftCheckError(f"SBOM path is not a file: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DriftCheckError(f"Cannot read SBOM {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise DriftCheckError(f"SBOM {path} is not valid UTF-8: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DriftCheckError(f"Malformed JSON in SBOM {path}: {exc}") from exc
    return parse_sbom_data(data, source=str(path))


def compare_inventories(
    manifest_deps: Sequence[Dependency],
    sbom_deps: Sequence[Dependency],
    manifest_path: str = "",
    sbom_path: str = "",
    warnings: Optional[List[str]] = None,
) -> DriftReport:
    m_map: Dict[str, Dependency] = {d.key: d for d in manifest_deps}
    s_map: Dict[str, Dependency] = {d.key: d for d in sbom_deps}
    items: List[DriftItem] = []
    matched = 0
    for key, m in m_map.items():
        s = s_map.get(key)
        if s is None:
            items.append(
                DriftItem(
                    kind="manifest_only",
                    name=m.name,
                    manifest_version=m.version,
                    sbom_version=None,
                )
            )
            continue
        matched += 1
        if m.version is not None and s.version is not None and m.version != s.version:
            items.append(
                DriftItem(
                    kind="version_mismatch",
                    name=m.name,
                    manifest_version=m.version,
                    sbom_version=s.version,
                )
            )
    for key, s in s_map.items():
        if key not in m_map:
            items.append(
                DriftItem(
                    kind="sbom_only",
                    name=s.name,
                    manifest_version=None,
                    sbom_version=s.version,
                )
            )
    items.sort(key=lambda i: (i.kind, i.name.lower()))
    return DriftReport(
        manifest_path=manifest_path,
        sbom_path=sbom_path,
        manifest_count=len(m_map),
        sbom_count=len(s_map),
        matched=matched,
        items=items,
        warnings=list(warnings or []),
    )


def run_check(manifest: Path, sbom: Path) -> DriftReport:
    manifest_deps, m_warn = load_manifest(manifest)
    sbom_deps, s_warn = load_sbom(sbom)
    return compare_inventories(
        manifest_deps,
        sbom_deps,
        manifest_path=str(manifest),
        sbom_path=str(sbom),
        warnings=m_warn + s_warn,
    )


_CSS = """
:root{
  --black:#000000; --near:#0a0a0a; --near2:#111111;
  --white:#ffffff; --off:#e5e5e5; --muted:#9a9a9a;
  --hair:#262626; --hair2:#404040;
  --ease:cubic-bezier(.22,.61,.36,1); --dur:.55s;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--black);color:var(--off);
  font-family:Inter,Helvetica Neue,Arial,sans-serif;line-height:1.5}
body{padding:48px 24px 96px}
.wrap{max-width:960px;margin:0 auto}
header.top{display:flex;justify-content:space-between;align-items:baseline;
  border-bottom:1px solid var(--hair);padding-bottom:18px;margin-bottom:36px;
  animation:rise var(--dur) var(--ease) both}
.brand{font-size:13px;letter-spacing:.28em;text-transform:uppercase;color:var(--white)}
.ver{font-size:12px;color:var(--muted);letter-spacing:.12em}
h1{font-size:28px;font-weight:600;color:var(--white);margin:0 0 6px}
.sub{color:var(--muted);font-size:13px;margin:0 0 28px}
.sub code{color:var(--off);background:var(--near2);border:1px solid var(--hair);
  padding:2px 6px;border-radius:3px;font-size:12px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:36px}
.card{background:var(--near);border:1px solid var(--hair);border-radius:6px;
  padding:18px;position:relative;overflow:hidden;
  animation:rise var(--dur) var(--ease) both}
.card .k{font-size:11px;letter-spacing:.18em;text-transform:uppercase;color:var(--muted)}
.card .v{font-size:32px;font-weight:600;color:var(--white);margin-top:8px;
  font-variant-numeric:tabular-nums}
.card.warn{border-color:var(--hair2)}
.card .bar{position:absolute;left:0;top:0;bottom:0;width:2px;background:var(--white);
  transform:scaleY(0);transform-origin:top;animation:bar var(--dur) var(--ease) both}
.card.ok .bar{background:var(--muted)}
section.block{margin-bottom:34px;animation:rise var(--dur) var(--ease) both}
section.block h2{font-size:12px;letter-spacing:.22em;text-transform:uppercase;
  color:var(--muted);font-weight:600;margin:0 0 14px;display:flex;align-items:center;gap:10px}
section.block h2::after{content:"";flex:1;height:1px;background:var(--hair)}
.filters{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}
.filters button{background:transparent;color:var(--muted);border:1px solid var(--hair);
  padding:7px 14px;border-radius:999px;font-size:12px;letter-spacing:.08em;cursor:pointer;
  transition:color .25s var(--ease),border-color .25s var(--ease),background .25s var(--ease),transform .25s var(--ease)}
.filters button:hover{color:var(--white);border-color:var(--hair2);transform:translateY(-1px)}
.filters button.active{color:var(--black);background:var(--white);border-color:var(--white)}
table{width:100%;border-collapse:collapse;font-size:13px}
thead th{text-align:left;color:var(--muted);font-weight:500;font-size:11px;
  letter-spacing:.14em;text-transform:uppercase;padding:0 10px 10px;border-bottom:1px solid var(--hair)}
tbody tr{border-bottom:1px solid var(--hair);transition:background .25s var(--ease)}
tbody tr:hover{background:var(--near2)}
tbody td{padding:12px 10px;vertical-align:top}
tbody tr.row{animation:row .5s var(--ease) both}
.badge{display:inline-block;font-size:10px;letter-spacing:.14em;text-transform:uppercase;
  padding:3px 8px;border-radius:3px;border:1px solid var(--hair2);color:var(--off);background:var(--near2)}
.badge.manifest_only{border-color:var(--white);color:var(--white)}
.badge.sbom_only{border-style:dashed}
.badge.version_mismatch{color:var(--muted)}
.mono{font-family:Consolas,Liberation Mono,monospace;font-size:12px}
.empty{color:var(--muted);font-size:13px;padding:18px 0;border-top:1px solid var(--hair)}
.pill{display:inline-flex;align-items:center;gap:8px;font-size:12px;color:var(--muted);
  border:1px solid var(--hair);border-radius:999px;padding:6px 12px;margin-bottom:22px}
.pill .dot{width:7px;height:7px;border-radius:50%;background:var(--white);
  animation:pulse 2.2s var(--ease) infinite}
.pill.clean .dot{background:var(--muted);animation:none}
footer{margin-top:56px;border-top:1px solid var(--hair);padding-top:18px;
  color:var(--muted);font-size:12px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
.warn-list{margin:0;padding:0;list-style:none}
.warn-list li{border-left:2px solid var(--hair2);padding:6px 12px;color:var(--muted);
  font-size:12px;margin-bottom:6px;background:var(--near)}
.hidden{display:none !important}
@keyframes rise{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
@keyframes row{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@keyframes bar{to{transform:scaleY(1)}}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.25}}
@media (max-width:720px){.grid{grid-template-columns:repeat(2,1fr)}body{padding:28px 16px 72px}}
@media (prefers-reduced-motion:reduce){*{animation:none !important;transition:none !important}
  .card .bar{transform:scaleY(1)}}
"""

_JS = """
(function(){
  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  document.querySelectorAll("[data-stagger]").forEach(function(el, i){
    if(reduce){ el.style.opacity="1"; el.style.transform="none"; return; }
    el.style.animationDelay = (i * 70) + "ms";
  });
  document.querySelectorAll("[data-count]").forEach(function(el){
    var target = parseInt(el.getAttribute("data-count"), 10) || 0;
    if(reduce){ el.textContent = String(target); return; }
    var start = null, dur = 720;
    function step(ts){
      if(!start) start = ts;
      var p = Math.min((ts - start) / dur, 1);
      var eased = 1 - Math.pow(1 - p, 3);
      el.textContent = String(Math.round(target * eased));
      if(p < 1) requestAnimationFrame(step);
    }
    requestAnimationFrame(step);
  });
  var buttons = document.querySelectorAll(".filters button");
  var rows = document.querySelectorAll("tbody tr[data-kind]");
  buttons.forEach(function(btn){
    btn.addEventListener("click", function(){
      var kind = btn.getAttribute("data-filter");
      buttons.forEach(function(b){ b.classList.toggle("active", b === btn); });
      rows.forEach(function(r){
        r.classList.toggle("hidden", !((kind === "all") || (r.getAttribute("data-kind") === kind)));
      });
    });
  });
})();
"""


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _badge(kind: str) -> str:
    return f'<span class="badge {_esc(kind)}">{_esc(kind)}</span>'


def _row_html(item: DriftItem, index: int) -> str:
    mv = item.manifest_version if item.manifest_version is not None else "\u2014"
    sv = item.sbom_version if item.sbom_version is not None else "\u2014"
    return (
        f'<tr class="row" data-kind="{_esc(item.kind)}" style="animation-delay:{index*45}ms">'
        f'<td>{_badge(item.kind)}</td>'
        f'<td class="mono">{_esc(item.name)}</td>'
        f'<td class="mono">{_esc(mv)}</td>'
        f'<td class="mono">{_esc(sv)}</td>'
        f"</tr>"
    )


def render_html(report: DriftReport) -> str:
    s = {
        "manifest_count": report.manifest_count,
        "sbom_count": report.sbom_count,
        "matched": report.matched,
        "manifest_only": len(report.manifest_only),
        "sbom_only": len(report.sbom_only),
        "version_mismatch": len(report.version_mismatch),
        "total_drift": report.total_drift,
    }
    status_class = "clean" if not report.has_drift else "drift"
    status_label = (
        "No drift detected"
        if not report.has_drift
        else f"{report.total_drift} drift finding(s)"
    )
    rows = (
        "\n".join(_row_html(item, i) for i, item in enumerate(report.items))
        if report.items
        else '<tr><td colspan="4" class="empty">No drift findings. Manifest and SBOM inventory agree.</td></tr>'
    )
    warnings_html = ""
    if report.warnings:
        lis = "\n".join(f"<li>{_esc(w)}</li>" for w in report.warnings)
        warnings_html = (
            '<section class="block" data-stagger style="animation-delay:120ms">'
            "<h2>Warnings</h2>"
            f'<ul class="warn-list">{lis}</ul></section>'
        )
    cards = [
        ("Manifest packages", s["manifest_count"], "ok"),
        ("SBOM packages", s["sbom_count"], "ok"),
        ("Matched", s["matched"], "ok"),
        ("Total drift", s["total_drift"], "warn" if report.total_drift else "ok"),
    ]
    cards_html = "\n".join(
        f'<div class="card {cls}" data-stagger>'
        f'<div class="bar"></div>'
        f'<div class="k">{_esc(label)}</div>'
        f'<div class="v" data-count="{count}">0</div></div>'
        for label, count, cls in cards
    )
    filter_buttons = (
        '<div class="filters">'
        f'<button class="active" data-filter="all">All ({s["total_drift"]})</button>'
        f'<button data-filter="manifest_only">Manifest only ({s["manifest_only"]})</button>'
        f'<button data-filter="sbom_only">SBOM only ({s["sbom_only"]})</button>'
        f'<button data-filter="version_mismatch">Version mismatch ({s["version_mismatch"]})</button>'
        "</div>"
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sbom-drift-check report</title>
<style>{_CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">SBOM Drift Check</div>
    <div class="ver">v{_esc(__version__)}</div>
  </header>
  <h1>Drift Report</h1>
  <p class="sub">Manifest: <code>{_esc(report.manifest_path)}</code> &nbsp;\u00b7&nbsp; SBOM: <code>{_esc(report.sbom_path)}</code></p>
  <div class="pill {status_class}"><span class="dot"></span>{_esc(status_label)}</div>
  <div class="grid">
    {cards_html}
  </div>
  <section class="block" data-stagger style="animation-delay:60ms">
    <h2>Findings</h2>
    {filter_buttons}
    <table>
      <thead><tr><th>Kind</th><th>Package</th><th>Manifest version</th><th>SBOM version</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </section>
  {warnings_html}
  <footer>
    <span>sbom-drift-check \u00b7 offline \u00b7 monochrome report</span>
    <span>manifest_only \u00b7 sbom_only \u00b7 version_mismatch</span>
  </footer>
</div>
<script>{_JS}</script>
</body>
</html>
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sbom-drift-check",
        description="Offline SBOM quality & manifest drift checker.",
    )
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--sbom", required=True, type=Path)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--html-out", type=Path, default=None)
    parser.add_argument("--fail-on-drift", action="store_true")
    parser.add_argument("--quiet", action="store_true")
    return parser


def _print_summary(report: DriftReport) -> None:
    print("sbom-drift-check")
    print(f"  manifest: {report.manifest_path} ({report.manifest_count} packages)")
    print(f"  sbom:     {report.sbom_path} ({report.sbom_count} packages)")
    print(f"  matched:  {report.matched}")
    print(
        f"  drift:    {report.total_drift} (manifest_only={len(report.manifest_only)}, "
        f"sbom_only={len(report.sbom_only)}, version_mismatch={len(report.version_mismatch)})"
    )
    for item in report.items:
        print(
            f"    - [{item.kind}] {item.name} manifest={item.manifest_version or '-'} "
            f"sbom={item.sbom_version or '-'}"
        )
    for w in report.warnings:
        print(f"  warning: {w}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = run_check(args.manifest, args.sbom)
    except DriftCheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"error: unexpected failure: {exc}", file=sys.stderr)
        return 3
    if not args.quiet:
        _print_summary(report)
    if args.json_out:
        try:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(
                json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            print(f"error: cannot write JSON report: {exc}", file=sys.stderr)
            return 4
    if args.html_out:
        try:
            args.html_out.parent.mkdir(parents=True, exist_ok=True)
            args.html_out.write_text(render_html(report), encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write HTML report: {exc}", file=sys.stderr)
            return 4
    if args.fail_on_drift and report.has_drift:
        return 1
    return 0


def _double_click_run() -> int:
    """Run the bundled example so double-clicking the file does something useful."""
    here = Path(__file__).resolve().parent
    manifest = here / "examples" / "drifted_pyproject.toml"
    sbom = here / "examples" / "drifted_sbom.json"
    html_out = here / "report.html"

    if not manifest.exists() or not sbom.exists():
        print("Bundled examples not found next to drift_check.py.")
        print(f"Looked for:\n  {manifest}\n  {sbom}")
        return 0

    report = run_check(manifest, sbom)
    _print_summary(report)
    html_out.write_text(render_html(report), encoding="utf-8")
    print()
    print(f"HTML report written to: {html_out}")
    print("Opening it in your browser...")
    try:
        import webbrowser

        webbrowser.open(html_out.resolve().as_uri())
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 1:
        # Double-clicked: run the bundled example, then keep the window open.
        try:
            rc = _double_click_run()
        except Exception:
            import traceback

            traceback.print_exc()
            rc = 1
        try:
            input("\nPress Enter to close...")
        except EOFError:
            pass
        raise SystemExit(rc)
    raise SystemExit(main())