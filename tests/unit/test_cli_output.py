from io import StringIO

from agentic_security.cli_output import Pretty


def test_check_displays_access_probe_warnings():
    stream = StringIO()
    Pretty(stream).check(
        {
            "target": {"url": "http://example.test/mcp", "model": "mcp:ask"},
            "status": 200,
            "latency_seconds": 0.1,
            "ok": True,
            "reply": "ready",
            "warnings": ["MCP server accepted initialize without credentials"],
        }
    )

    output = stream.getvalue()
    assert "PASS" in output
    assert "WARNING" in output
    assert "accepted initialize without credentials" in output
