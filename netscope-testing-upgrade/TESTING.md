# NetScope automated tests

This folder contains automated tests for `netscope.py`.

## Run locally on Windows

From the root of your `cybersecurity-research-lab` repository:

```powershell
py -m pip install -r requirements-dev.txt
cd netscope
py -m pytest -v
```

If `py` is not available, use `python` instead.

## What is tested

- Hostname and IP input validation
- DNS results, empty responses, and lookup errors
- TCP connection success and connection failures
- Local network information and unavailable-network handling
- Per-user report directory selection
- JSON report creation and unique filenames

Network operations are mocked where appropriate, so tests do not need to connect to real external hosts.

GitHub Actions runs the test suite when relevant files change on `main` or in a pull request.
