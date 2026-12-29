from unfair_osint.registry import TOOLS, run_tool

def test_registry_has_fifty_tools():
    assert len(TOOLS) == 50
    assert len({t.id for t in TOOLS}) == 50

def test_text_hash_tool():
    result = run_tool("U011", "abc")
    assert result["result"]["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

def test_base64_tool():
    assert run_tool("U014", "hello")["result"]["base64"] == "aGVsbG8="

def test_unknown_tool_rejected():
    try: run_tool("NOPE", "x")
    except ValueError as exc: assert "Unknown tool" in str(exc)
    else: raise AssertionError("Expected ValueError")
