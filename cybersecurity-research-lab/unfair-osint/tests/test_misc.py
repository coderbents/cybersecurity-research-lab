from unfair_osint.tools.misc import sha256_validate, cve_ids, mac_normalize, unix_timestamp

def test_sha256_format():
    assert sha256_validate("a"*64)["valid_sha256_format"] is True
    assert sha256_validate("abc")["valid_sha256_format"] is False

def test_cve_extraction():
    assert cve_ids("CVE-2024-1234 and cve-2023-98765")["cve_ids"] == ["CVE-2023-98765", "CVE-2024-1234"]

def test_mac_normalization():
    assert mac_normalize("AA-BB-CC-DD-EE-FF")["normalized"] == "aa:bb:cc:dd:ee:ff"

def test_timestamp():
    assert unix_timestamp("0")["utc"].startswith("1970-01-01")
