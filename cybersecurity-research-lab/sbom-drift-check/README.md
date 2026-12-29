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
