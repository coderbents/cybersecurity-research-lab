# NetScope

A beginner-friendly Python network diagnostics toolkit. NetScope provides DNS lookups, a basic HTTPS-port connectivity/latency check, local network information, and JSON diagnostic reports. The terminal interface clears between actions to keep the display tidy. Reports are saved in a per-user writable folder to avoid permission errors.

## Requirements

- Python 3.10 or newer
- No third-party packages required

## Run

```bash
python netscope.py
```

On Windows, `py netscope.py` also works when the Python launcher is installed.

## Features

- **DNS lookup:** resolves a hostname to its available IP addresses.
- **Connectivity test:** attempts a TCP connection to port 443 and measures connection time. This is not an ICMP ping.
- **Local network information:** displays the computer name, detected local IP, operating system, and Python version.
- **Diagnostic reports:** saves collected results as JSON files in your user data folder (`%LOCALAPPDATA%\\NetScope\\reports` on Windows, or `$XDG_DATA_HOME/NetScope/reports` on Linux/macOS).
- **Clean terminal flow:** clears the screen before returning to the main menu after each action.

## Safety and scope

Only test systems and networks you own or have permission to assess. NetScope performs simple DNS queries and a single TCP connection to the specified host on port 443. It does not scan ports, exploit systems, or attempt authentication.

## Learning notes

- `socket.getaddrinfo()` performs DNS/address resolution.
- `socket.create_connection()` makes a TCP connection with a timeout.
- `time.perf_counter()` measures elapsed time.
- `json` writes structured diagnostic reports.
- `os.system("cls")` or `os.system("clear")` clears the terminal on the relevant operating system.

## License

MIT License. Add your name and the year before publishing if you choose this license.
