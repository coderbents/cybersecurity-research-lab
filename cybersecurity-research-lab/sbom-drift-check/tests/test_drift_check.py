"""Pytest unit tests for sbom-drift-check."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import drift_check as dc

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _dep(name, version=None):
    return dc.Dependency(name=name, version=version)


def test_parse_requirements_basic():
    text = "\n".join([
        "# comment", "requests==2.31.0", "Flask>=3.0",
        "urllib3==2.2.1  # inline", "packaging",
        "-e git+https://example.com/repo.git#egg=local",
        "--index-url https://pypi.org/simple", "",
    ])
    deps = {d.key: d for d in dc.parse_requirements(text)}
    assert deps["requests"].version == "2.31.0"
    assert deps["flask"].version is None
    assert deps["urllib3"].version == "2.2.1"
    assert deps["packaging"].version is None
    assert "local" not in deps
    assert len(deps) == 4


def test_parse_requirements_extras_and_markers():
    text = "requests[security]==2.31.0 ; python_version >= '3.9'\nurllib3===2.2.1\n"
    deps = {d.key: d for d in dc.parse_requirements(text)}
    assert deps["requests"].version == "2.31.0"
    assert deps["urllib3"].version == "2.2.1"


def test_parse_requirements_wildcard_pin():
    deps = {d.key: d for d in dc.parse_requirements("requests==2.31.*\n")}
    assert deps["requests"].version == "2.31"


def test_parse_pyproject_pep621():
    text = """
[project]
name = "x"
dependencies = ["requests==2.32.0", "click>=8.0"]

[project.optional-dependencies]
dev = ["pytest==8.1.1"]
"""
    deps = {d.key: d for d in dc.parse_pyproject(text)}
    assert deps["requests"].version == "2.32.0"
    assert deps["click"].version is None
    assert deps["pytest"].version == "8.1.1"


def test_parse_sbom_cyclonedx():
    data = {"bomFormat": "CycloneDX", "components": [
        {"name": "requests", "version": "2.31.0"},
        {"name": "Flask", "version": "3.0.2"},
        {"type": "library"},
    ]}
    deps, warnings = dc.parse_sbom_data(data)
    keys = {d.key: d for d in deps}
    assert keys["requests"].version == "2.31.0"
    assert keys["flask"].version == "3.0.2"
    assert warnings == []


def test_parse_sbom_spdx():
    data = {"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "requests", "versionInfo": "2.31.0"},
        {"name": "urllib3", "versionInfo": "2.2.1"},
    ]}
    deps, _ = dc.parse_sbom_data(data)
    keys = {d.key: d for d in deps}
    assert keys["requests"].version == "2.31.0"
    assert keys["urllib3"].version == "2.2.1"


def test_parse_sbom_dependency_map():
    data = {"dependencies": {"requests": "2.31.0", "flask": {"version": "3.0.2"}}}
    deps, _ = dc.parse_sbom_data(data)
    keys = {d.key: d for d in deps}
    assert keys["requests"].version == "2.31.0"
    assert keys["flask"].version == "3.0.2"


def test_parse_sbom_non_object_raises():
    with pytest.raises(dc.DriftCheckError):
        dc.parse_sbom_data(["not", "an", "object"])


def test_compare_clean():
    manifest = [_dep("requests", "2.31.0"), _dep("flask", "3.0.2")]
    sbom = [_dep("Requests", "2.31.0"), _dep("flask", "3.0.2")]
    report = dc.compare_inventories(manifest, sbom)
    assert not report.has_drift
    assert report.matched == 2


def test_compare_manifest_only():
    report = dc.compare_inventories(
        [_dep("requests", "2.31.0"), _dep("click", "8.1.7")],
        [_dep("requests", "2.31.0")],
    )
    assert [i.name for i in report.manifest_only] == ["click"]


def test_compare_sbom_only():
    report = dc.compare_inventories(
        [_dep("requests", "2.31.0")],
        [_dep("requests", "2.31.0"), _dep("jinja2", "3.1.3")],
    )
    assert [i.name for i in report.sbom_only] == ["jinja2"]


def test_compare_version_mismatch():
    report = dc.compare_inventories([_dep("requests", "2.32.0")], [_dep("requests", "2.31.0")])
    assert len(report.version_mismatch) == 1
    assert report.version_mismatch[0].manifest_version == "2.32.0"
    assert report.version_mismatch[0].sbom_version == "2.31.0"


def test_compare_unpinned_no_mismatch():
    report = dc.compare_inventories([_dep("requests", None)], [_dep("requests", "2.31.0")])
    assert report.version_mismatch == []


def test_examples_clean():
    report = dc.run_check(EXAMPLES / "clean_requirements.txt", EXAMPLES / "clean_sbom.json")
    assert not report.has_drift
    assert report.matched == 4


def test_examples_drifted():
    report = dc.run_check(EXAMPLES / "drifted_pyproject.toml", EXAMPLES / "drifted_sbom.json")
    assert report.has_drift
    assert {i.name for i in report.manifest_only} == {"click", "pytest"}
    assert {i.name for i in report.sbom_only} == {"jinja2", "itsdangerous"}
    assert {i.name for i in report.version_mismatch} == {"requests"}


def test_load_manifest_missing(tmp_path):
    with pytest.raises(dc.DriftCheckError, match="not found"):
        dc.load_manifest(tmp_path / "nope.txt")


def test_load_sbom_malformed_json(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(dc.DriftCheckError, match="Malformed JSON"):
        dc.load_sbom(p)


def test_cli_clean_exit_zero(capsys):
    rc = dc.main(["--manifest", str(EXAMPLES / "clean_requirements.txt"),
                  "--sbom", str(EXAMPLES / "clean_sbom.json")])
    assert rc == 0
    assert "drift:" in capsys.readouterr().out


def test_cli_fail_on_drift():
    rc = dc.main(["--manifest", str(EXAMPLES / "drifted_pyproject.toml"),
                  "--sbom", str(EXAMPLES / "drifted_sbom.json"),
                  "--fail-on-drift", "--quiet"])
    assert rc == 1


def test_cli_writes_json_and_html(tmp_path):
    json_out = tmp_path / "report.json"
    html_out = tmp_path / "report.html"
    rc = dc.main(["--manifest", str(EXAMPLES / "drifted_pyproject.toml"),
                  "--sbom", str(EXAMPLES / "drifted_sbom.json"),
                  "--json-out", str(json_out), "--html-out", str(html_out), "--quiet"])
    assert rc == 0
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["summary"]["total_drift"] == 5
    html_text = html_out.read_text(encoding="utf-8")
    assert "Drift Report" in html_text and "prefers-reduced-motion" in html_text


def test_render_html_escapes_content():
    report = dc.DriftReport(
        manifest_path="<script>alert(1)</script>", sbom_path="sbom.json",
        manifest_count=1, sbom_count=1, matched=1,
        items=[dc.DriftItem(kind="manifest_only", name="<b>evil</b>")],
    )
    html_text = dc.render_html(report)
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
