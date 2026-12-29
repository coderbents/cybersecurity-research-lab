# Unfair OSINT

**An open-source intelligence and digital research workbench.**

Unfair OSINT brings practical, privacy-conscious research utilities into one modular Python application. It includes a local browser interface and a desktop launcher, with a shared tool engine.

> **Responsible-use boundary:** This project is designed for public-source research, defensive security, and analysis of data you own or are authorized to examine. It does not include credential theft, account access, covert tracking, person-targeting workflows, port scanning, exploitation, or mass collection of personal data. Use it lawfully and respect site terms and privacy.

## Features

- Local web interface at `http://127.0.0.1:8765`
- Desktop launcher using Tkinter (opens the same local workbench)
- Modular tool registry with 50 safe utilities
- Domain and URL parsing, DNS lookups, TLS certificate inspection, and basic HTTP response metadata
- Text, IOC, hash, encoding, timestamp, and file-analysis utilities
- JSON export of tool results
- No accounts, telemetry, analytics, or remote backend
- Python standard library only at runtime

## Requirements

- Python 3.10+
- Tkinter is included with most standard Windows Python installations
- Internet access is only needed for tools explicitly marked **Network**

## Run

From the project root:

```powershell
py run_web.py
```

Then open `http://127.0.0.1:8765`.

For the desktop launcher:

```powershell
py run_desktop.py
```

## Tests

```powershell
py -m pip install -r requirements-dev.txt
py -m pytest -v
```

The automated tests mock network operations and do not contact public hosts.

## Project layout

```text
unfair-osint/
├── run_web.py
├── run_desktop.py
├── requirements-dev.txt
├── LICENSE
├── unfair_osint/
│   ├── app.py
│   ├── registry.py
│   ├── safety.py
│   ├── tools/
│   └── web/
├── tests/
└── docs/
```

## Network safety

Network utilities accept a single hostname or URL at a time. They reject localhost, private, loopback, link-local, and reserved IP destinations. They do not follow redirects. They use short timeouts and do not crawl, enumerate subdomains, scan ports, or run exploit checks. Only query systems you own or have permission to research.

## License

MIT. See `LICENSE`.
