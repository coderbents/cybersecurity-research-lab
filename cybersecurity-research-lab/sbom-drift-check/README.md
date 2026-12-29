# sbom-drift-check

Offline SBOM quality & manifest drift checker.

## Install

    python -m pip install -e .
    python -m pip install -e ".[dev]"

## Usage

    sbom-drift-check --manifest examples/clean_requirements.txt --sbom examples/clean_sbom.json
    sbom-drift-check --manifest examples/drifted_pyproject.toml --sbom examples/drifted_sbom.json --json-out report.json --html-out report.html --fail-on-drift

## Test

    pytest
## How it's useful
sbom-drift-check solves a real problem in software supply-chain security: the SBOM you ship doesn't match what you actually built.

An SBOM (Software Bill of Materials) is a machine-readable inventory of every dependency in your software. Regulations and customers increasingly require them. But SBOMs go stale fast:

A developer bumps requests in requirements.txt but the SBOM is regenerated from a cached lock file → version mismatch

A new dependency is added to the manifest but nobody regenerates the SBOM → manifest only

A transitive dependency shows up in the SBOM that isn't declared anywhere → SBOM only

Each of those is a real audit finding. sbom-drift-check catches all three in one command, offline, with no network calls and no external services. That makes it useful for:

CI pipelines — run it on every PR with --fail-on-drift; the build fails if the SBOM has drifted from the manifest

Compliance audits — attach the JSON or HTML report as evidence that manifest and SBOM agree

Security reviews — spot undeclared dependencies (sbom_only) that might have been pulled in silently

Release gates — block a release if the shipped SBOM doesn't match the shipped code

The black-and-white animated HTML report is deliberately minimal: no colors, no external fonts, no JavaScript dependencies, and it respects prefers-reduced-motion. It renders identically in any browser and can be attached to a ticket or printed cleanly.

## How to use it
Double-click (what you already have working)
Double-click drift_check.py → runs the bundled drifted example → prints findings → writes report.html → opens it in your browser → pauses.

## From a terminal (the real CLI)
Open PowerShell in the project folder:

powershell
# Clean example — no drift, exit code 0
py drift_check.py --manifest examples\clean_requirements.txt --sbom examples\clean_sbom.json

# Drifted example — writes both reports, exit code 1 because of --fail-on-drift
py drift_check.py --manifest examples\drifted_pyproject.toml --sbom examples\drifted_sbom.json --json-out report.json --html-out report.html --fail-on-drift

# Check the exit code (1 means drift was found)
echo $LASTEXITCODE
As an installed command
powershell
py -m pip install -e .
sbom-drift-check --manifest examples\drifted_pyproject.toml --sbom examples\drifted_sbom.json --fail-on-drift
Now sbom-drift-check works from any directory, like a normal CLI tool.

Flags
Flag	What it does
--manifest PATH	requirements.txt or pyproject.toml (required)
--sbom PATH	CycloneDX, SPDX, or dependencies-map JSON (required)
--json-out PATH	Write machine-readable JSON report
--html-out PATH	Write the monochrome animated HTML report
--fail-on-drift	Exit 1 if any drift is found (for CI)
--quiet	Suppress the stdout summary
Exit codes
Code	Meaning
0	Clean, or drift found without --fail-on-drift
1	Drift found with --fail-on-drift
2	Input error (missing file, bad JSON, bad TOML)
3	Unexpected error
4	Could not write an output file
Using it in CI (GitHub Actions)
Create .github/workflows/sbom-drift.yml:

yaml
name: SBOM Drift Check

on:
  pull_request:
  push:
    branches: [main]

jobs:
  drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python -m pip install -e .
      - run: pytest
      - name: Check manifest vs SBOM
        run: |
          sbom-drift-check \
            --manifest requirements.txt \
            --sbom sbom.json \
            --json-out drift-report.json \
            --html-out drift-report.html \
            --fail-on-drift
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: sbom-drift-report
          path: |
            drift-report.json
            drift-report.html
Every PR now fails if the manifest and SBOM have drifted, and the reports are attached as build artifacts.

Using it with your own files
Point --manifest at your real requirements.txt or pyproject.toml, and --sbom at your real SBOM file. The tool auto-detects the SBOM format:

CycloneDX (components array) — what cyclonedx-py, syft, and most tools produce

SPDX (packages array) — what spdx-tools produces

Simple map ({"dependencies": {"name": "1.2.3"}}) — a hand-written or custom lock file

If your SBOM is in another format, the tool warns No recognized inventory rather than crashing, so you'll see exactly what happened.
