import json
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import netscope


@pytest.mark.parametrize(
    "value, expected",
    [
        ("example.com", "example.com"),
        ("  example.com  ", "example.com"),
        ("127.0.0.1", "127.0.0.1"),
        ("2001:db8::1", "2001:db8::1"),
    ],
)
def test_clean_host_accepts_hostnames_and_ips(value, expected):
    assert netscope.clean_host(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "https://example.com",
        "example.com/path",
        "user@example.com",
        "example.com?query=1",
        "example .com",
        "x" * 254,
    ],
)
def test_clean_host_rejects_invalid_values(value):
    with pytest.raises(ValueError):
        netscope.clean_host(value)


def test_dns_lookup_returns_unique_sorted_addresses(monkeypatch):
    records = [
        (None, None, None, None, ("192.0.2.2", 0)),
        (None, None, None, None, ("192.0.2.1", 0)),
        (None, None, None, None, ("192.0.2.2", 0)),
    ]
    monkeypatch.setattr(netscope.socket, "getaddrinfo", lambda *a, **k: records)

    assert netscope.dns_lookup("example.com") == ["192.0.2.1", "192.0.2.2"]


def test_dns_lookup_raises_when_no_addresses_returned(monkeypatch):
    monkeypatch.setattr(netscope.socket, "getaddrinfo", lambda *a, **k: [])
    with pytest.raises(OSError, match="No addresses"):
        netscope.dns_lookup("example.com")


def test_dns_lookup_propagates_resolution_error(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror("name lookup failed")

    monkeypatch.setattr(netscope.socket, "getaddrinfo", fail)
    with pytest.raises(socket.gaierror):
        netscope.dns_lookup("invalid.example")


def test_connectivity_test_returns_host_port_and_latency(monkeypatch):
    connection = MagicMock()
    connection.__enter__.return_value = connection
    monkeypatch.setattr(netscope.socket, "create_connection", lambda *a, **k: connection)
    ticks = iter([10.0, 10.025])
    monkeypatch.setattr(netscope.time, "perf_counter", lambda: next(ticks))

    result = netscope.connectivity_test("example.com")

    assert result["host"] == "example.com"
    assert result["port"] == 443
    assert result["reachable"] is True
    assert result["latency_ms"] == 25.0


def test_connectivity_test_propagates_connection_error(monkeypatch):
    def fail(*args, **kwargs):
        raise TimeoutError("connection timed out")

    monkeypatch.setattr(netscope.socket, "create_connection", fail)
    with pytest.raises(TimeoutError):
        netscope.connectivity_test("example.com", timeout=0.1)


def test_local_network_info_returns_expected_fields(monkeypatch):
    monkeypatch.setattr(netscope.socket, "gethostname", lambda: "test-machine")
    monkeypatch.setattr(netscope, "platform", MagicMock(
        platform=lambda: "Test OS",
        python_version=lambda: "3.test",
    ))

    result = netscope.local_network_info()

    assert result["computer_name"] == "test-machine"
    assert result["operating_system"] == "Test OS"
    assert result["python_version"] == "3.test"
    assert "local_ip" in result


def test_local_network_info_handles_socket_error(monkeypatch):
    class FailingSocket:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def connect(self, address):
            raise OSError("network unavailable")

    monkeypatch.setattr(netscope.socket, "socket", FailingSocket)
    result = netscope.local_network_info()
    assert result["local_ip"] == "Unavailable"


def test_get_report_dir_uses_localappdata_on_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(
        netscope,
        "os",
        SimpleNamespace(name="nt", environ={"LOCALAPPDATA": str(tmp_path)}),
    )
    assert netscope.get_report_dir() == tmp_path / "NetScope" / "reports"


def test_get_report_dir_uses_xdg_data_home_on_non_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(
        netscope,
        "os",
        SimpleNamespace(name="posix", environ={"XDG_DATA_HOME": str(tmp_path)}),
    )
    assert netscope.get_report_dir() == tmp_path / "NetScope" / "reports"


def test_save_report_creates_valid_json(monkeypatch, tmp_path):
    monkeypatch.setattr(netscope, "get_report_dir", lambda: tmp_path)
    data = {
        "tool": "NetScope",
        "version": netscope.VERSION,
        "tests": [{"test": "dns_lookup", "host": "example.com"}],
    }

    report_path = netscope.save_report(data)

    assert report_path.exists()
    assert report_path.parent == tmp_path
    assert json.loads(report_path.read_text(encoding="utf-8")) == data


def test_save_report_uses_distinct_filenames(monkeypatch, tmp_path):
    monkeypatch.setattr(netscope, "get_report_dir", lambda: tmp_path)
    first = netscope.save_report({"run": 1})
    second = netscope.save_report({"run": 2})

    assert first != second
    assert json.loads(first.read_text(encoding="utf-8")) == {"run": 1}
    assert json.loads(second.read_text(encoding="utf-8")) == {"run": 2}
