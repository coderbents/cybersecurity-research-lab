# Architecture

Unfair OSINT uses a shared Python tool registry. The desktop shell and local web UI both call the same `run_tool()` function.

- `tools/domain.py`: single-host DNS, TLS, and HTTP metadata utilities
- `tools/text.py`: offline string and indicator transforms
- `tools/files.py`: local, read-only file analysis
- `tools/misc.py`: timestamp, JWT decoding, CVE and format helpers
- `safety.py`: hostname, URL, and public-IP validation
- `registry.py`: stable tool IDs and metadata
- `app.py`: loopback-only browser interface
- `desktop.py`: Tkinter desktop interface

## Adding a tool

1. Implement a small function in the appropriate module.
2. Add a `Tool` entry in `registry.py` with a new unique ID.
3. Add a unit test.
4. Update the README if the capability changes user-facing behavior.

## Network model

The browser server binds only to `127.0.0.1`. Network tools perform one bounded request and reject private/local destinations. HTTP redirects are not followed. There is no crawler, scanner, exploit module, credential workflow, or people-search engine.
