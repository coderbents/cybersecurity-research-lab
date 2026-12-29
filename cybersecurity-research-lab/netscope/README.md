# NetScope

**NetScope** is a beginner-friendly, terminal-based network diagnostics toolkit written in Python. It uses only the Python standard library at runtime.

## Features

- DNS lookup for a hostname or IP address
- TCP connectivity check to HTTPS port 443, including elapsed time
- Local network and system information
- Save a diagnostic report as JSON
- Graceful handling of invalid input and Ctrl+C
- Windows and Linux/macOS-compatible terminal behavior

## Requirements

- Python 3.10 or newer
- Internet access is only needed for live DNS/connectivity checks

## Run

From this folder:

```powershell
py netscope.py
```

Choose an option from the menu. Only test systems and hosts you own or are authorized to check.

## Save location

Reports are saved in a per-user application data folder:

- Windows: `%LOCALAPPDATA%\NetScope\reports`
- Linux/macOS: `$XDG_DATA_HOME/NetScope/reports`, or `~/.local/share/NetScope/reports` if `XDG_DATA_HOME` is not set

## Run automated tests

From this folder:

```powershell
py -m pip install -r ..\requirements-dev.txt
py -m pytest -v
```

The tests mock network calls and do not contact external hosts.
