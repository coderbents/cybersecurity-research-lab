"""NetScope: simple, beginner-friendly network diagnostics."""

from __future__ import annotations

import json
import os
import platform
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.1.1"


def get_report_dir() -> Path:
    """Return a per-user folder that is normally writable."""
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return root / "NetScope" / "reports"


def clear_screen() -> None:
    """Clear the terminal using the command appropriate for this OS."""
    os.system("cls" if os.name == "nt" else "clear")


def clean_host(value: str) -> str:
    """Validate a hostname or IP address without accepting a URL/path."""
    host = value.strip()
    if not host or any(char.isspace() for char in host) or any(c in host for c in "/\\@?#"):
        raise ValueError("Enter a hostname (example.com) or IP address, not a URL.")
    if len(host) > 253:
        raise ValueError("That hostname is too long.")
    return host


def dns_lookup(host: str) -> list[str]:
    results = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    addresses = sorted({item[4][0] for item in results})
    if not addresses:
        raise OSError("No addresses were returned.")
    return addresses


def connectivity_test(host: str, port: int = 443, timeout: float = 3.0) -> dict:
    """Test a normal TCP connection to the host's HTTPS port."""
    started = time.perf_counter()
    with socket.create_connection((host, port), timeout=timeout):
        elapsed_ms = (time.perf_counter() - started) * 1000
    return {"host": host, "port": port, "reachable": True, "latency_ms": round(elapsed_ms, 2)}


def local_network_info() -> dict:
    hostname = socket.gethostname()
    local_ip = "Unavailable"
    try:
        # UDP connect determines the outbound interface; it does not send a packet.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("1.1.1.1", 53))
            local_ip = sock.getsockname()[0]
    except OSError:
        pass
    return {
        "computer_name": hostname,
        "local_ip": local_ip,
        "operating_system": platform.platform(),
        "python_version": platform.python_version(),
    }


def save_report(data: dict) -> Path:
    report_dir = get_report_dir()
    report_dir.mkdir(parents=True, exist_ok=True)
    filename = f"netscope-report-{datetime.now().strftime('%Y%m%d-%H%M%S-%f')}.json"
    path = report_dir / filename
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def show_header() -> None:
    print("=" * 52)
    print("                     NETSCOPE")
    print("            Network Diagnostics Toolkit")
    print(f"                      v{VERSION}")
    print("=" * 52)


def pause_and_clear() -> None:
    input("\nPress Enter to return to the menu...")
    clear_screen()


def show_local_info() -> dict:
    info = local_network_info()
    print("\nLOCAL NETWORK INFORMATION")
    print("-" * 52)
    for key, value in info.items():
        print(f"{key.replace('_', ' ').title():<22} {value}")
    return info


def main() -> None:
    clear_screen()
    report = {
        "tool": "NetScope",
        "version": VERSION,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "local_network": local_network_info(),
        "tests": [],
    }

    try:
        while True:
            show_header()
            print("\n  1. DNS lookup")
            print("  2. Connectivity and latency test (TCP/443)")
            print("  3. Show local network information")
            print("  4. Save diagnostic report")
            print("  5. Exit")
            print("\n" + "-" * 52)
            choice = input("  Select an option [1-5]: ").strip()

            if choice in {"1", "2"}:
                clear_screen()
                show_header()
                try:
                    host = clean_host(input("\n  Hostname or IP address: "))
                    print("\n  Working... please wait.\n")
                    if choice == "1":
                        addresses = dns_lookup(host)
                        result = {"test": "dns_lookup", "host": host, "addresses": addresses}
                        print("DNS LOOKUP SUCCESSFUL")
                        print("-" * 52)
                        for address in addresses:
                            print(f"  • {address}")
                    else:
                        result = {"test": "connectivity", **connectivity_test(host)}
                        print("CONNECTIVITY TEST SUCCESSFUL")
                        print("-" * 52)
                        print(f"  Host          {host}")
                        print(f"  Port          {result['port']}")
                        print(f"  Response time {result['latency_ms']} ms")
                    report["tests"].append(result)
                except (OSError, ValueError) as error:
                    print("TEST COULD NOT BE COMPLETED")
                    print("-" * 52)
                    print(f"  {error}")
                    report["tests"].append({
                        "test": "dns_lookup" if choice == "1" else "connectivity",
                        "error": str(error),
                    })
                pause_and_clear()

            elif choice == "3":
                clear_screen()
                show_header()
                show_local_info()
                pause_and_clear()

            elif choice == "4":
                clear_screen()
                show_header()
                try:
                    path = save_report(report)
                    print("\nREPORT SAVED SUCCESSFULLY")
                    print("-" * 52)
                    print(f"  Location: {path.resolve()}")
                    print(f"  Tests included: {len(report['tests'])}")
                except OSError as error:
                    print(f"\nCould not save report: {error}")
                pause_and_clear()

            elif choice == "5":
                clear_screen()
                show_header()
                print("\n  Thanks for using NetScope. Goodbye!\n")
                break

            else:
                print("\n  Invalid choice. Please enter a number from 1 to 5.")
                pause_and_clear()

    except (KeyboardInterrupt, EOFError):
        clear_screen()
        print("\nNetScope closed. Goodbye!\n")


if __name__ == "__main__":
    main()
