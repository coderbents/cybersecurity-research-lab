import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import netscope


@pytest.mark.parametrize("value", [
    "example.com", "  example.com  ", "127.0.0.1", "::1"
])
def test_clean_host_accepts_hostname_and_ip(value):
    assert netscope.clean_host(value) == value.strip()


@pytest.mark.parametrize("value", [
    "", "   ", "https://example.com", "example.com/path",
    "user@example.com", "example.com?x=1", "two words",
    "x" * 254,
])
def test_clean_host_rejects_invalid_input(value):
    with pytest.raises(ValueError):
        netscope.clean_host(value)


def test_dns_lookup_returns_unique_sorted_addresses(monkeypatch):
    fake_results = [
        (None, None, None, None, ("2.2.2.2", 0)),
        (None, None, None, None, ("1.1.1.1", 0)),
        (None, None, None, None, ("2.2.2.2", 0)),
    ]
    monkeypatch.setattr(netscope.socket, "getaddrinfo", lambda *a, **k: fake_results)
    assert netscope.dns_lookup("example.com") == ["1.1.1.1", "2.2.2.2"]


def test_dns_lookup_empty_results_raises(monkeypatch):
    monkeypatch.setattr(netscope.socket, "getaddrinfo", lambda *a, **k: [])
    with pytest.raises(OSError):
        netscope.dns_lookup("example.com")


def test_dns_lookup_propagates_lookup_error(monkeypatch):
    def fail(*args, **kwargs):
        raise socket_error()
    socket_error = netscope.socket.gaierror
    monkeypatch.setattr(netscope.socket, "getaddrinfo", fail)
    with pytest.raises(socket_error):
        netscope.dns_lookup("bad.invalid")


def test_connectivity_test_success(monkeypatch):
    class FakeConnection:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    ticks = iter([10.0, 10.025])
    monkeypatch.setattr(netscope.socket, "create_connection", lambda *a, **k: FakeConnection())
    monkeypatch.setattr(netscope.time, "perf_counter", lambda: next(ticks))
    assert netscope.connectivity_test("example.com") == {
        "host": "example.com", "port": 443, "reachable": True, "latency_ms": 25.0
    }


def test_connectivity_test_connection_error(monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("connection refused")
    monkeypatch.setattr(netscope.socket, "create_connection", fail)
    with pytest.raises(OSError, match="connection refused"):
        netscope.connectivity_test("example.com")


def test_local_network_info_success(monkeypatch):
    class FakeSocket:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def connect(self, address):
            self.address = address
        def getsockname(self):
            return ("192.0.2.10", 12345)

    monkeypatch.setattr(netscope.socket, "gethostname", lambda: "test-pc")
    monkeypatch.setattr(netscope.socket, "socket", lambda *a, **k: FakeSocket())
    monkeypatch.setattr(netscope.platform, "platform", lambda: "TestOS")
    monkeypatch.setattr(netscope.platform, "python_version", lambda: "3.test")
    info = netscope.local_network_info()
    assert info == {
        "computer_name": "test-pc",
        "local_ip": "192.0.2.10",
        "operating_system": "TestOS",
        "python_version": "3.test",
    }


def test_local_network_info_handles_socket_error(monkeypatch):
    class FakeSocket:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def connect(self, address):
            raise OSError("no network")
    monkeypatch.setattr(netscope.socket, "socket", lambda *a, **k: FakeSocket())
    monkeypatch.setattr(netscope.socket, "gethostname", lambda: "test-pc")
    assert netscope.local_network_info()["local_ip"] == "Unavailable"


def test_get_report_dir_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(netscope, "os", SimpleNamespace(
        name="nt",
        environ={"LOCALAPPDATA": str(tmp_path)},
    ))
    assert netscope.get_report_dir() == tmp_path / "NetScope" / "reports"


def test_get_report_dir_non_windows(monkeypatch, tmp_path):
    monkeypatch.setattr(netscope, "os", SimpleNamespace(
        name="posix",
        environ={"XDG_DATA_HOME": str(tmp_path)},
    ))
    assert netscope.get_report_dir() == tmp_path / "NetScope" / "reports"


def test_save_report_creates_json_and_unique_files(monkeypatch, tmp_path):
    monkeypatch.setattr(netscope, "get_report_dir", lambda: tmp_path / "reports")
    data = {"tool": "NetScope", "tests": []}
    first = netscope.save_report(data)
    second = netscope.save_report(data)
    assert first.exists() and second.exists()
    assert first != second
    assert json.loads(first.read_text(encoding="utf-8")) == data
