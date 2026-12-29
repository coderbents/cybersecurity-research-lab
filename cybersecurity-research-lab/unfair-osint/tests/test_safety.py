import pytest
from unfair_osint.safety import normalize_host, normalize_public_url, ensure_public_ip

@pytest.mark.parametrize("value", ["example.com", "sub.example.org"])
def test_valid_hosts(value):
    assert normalize_host(value) == value

@pytest.mark.parametrize("value", ["localhost", "127.0.0.1", "192.168.1.1", "10.0.0.1", "bad host", "https://example.com"])
def test_reject_unsafe_or_invalid_hosts(value):
    with pytest.raises(ValueError): normalize_host(value)

def test_url_normalization():
    assert normalize_public_url("example.com/path#frag") == "https://example.com/path"

def test_url_rejects_private_host():
    with pytest.raises(ValueError): normalize_public_url("http://127.0.0.1")

def test_public_ip():
    assert ensure_public_ip("8.8.8.8") == "8.8.8.8"

def test_private_ip_rejected():
    with pytest.raises(ValueError): ensure_public_ip("192.168.0.1")
