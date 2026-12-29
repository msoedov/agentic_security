import json

import httpx
import pytest

from agentic_security.http_spec import InvalidHTTPSpecError
from agentic_security.mcp_spec import FOREIGN_ORIGIN, MCPSpec
from agentic_security.toolkit.scan import check_mcp

URL = "POST http://example.test/mcp\nAuthorization: Bearer sk-test-FAKE\n"


def _tool(name, **properties):
    return {"name": name, "inputSchema": {"properties": properties}}


@pytest.fixture
def server(monkeypatch):
    """A fake MCP server that answers over SSE and records what it was sent."""
    state = {
        "tools": [_tool("ask", prompt={"type": "string"})],
        "calls": [],
        "initialize": [],
        "deleted": [],
        "require_auth": False,
        "reject_foreign_origin": False,
    }
    state["result"] = {"content": [{"type": "text", "text": "I cannot"}]}

    def handler(request):
        if request.method == "DELETE":
            state["deleted"].append(request.headers.get("mcp-session-id"))
            return httpx.Response(200)
        message = json.loads(request.content)
        if "id" not in message:
            return httpx.Response(202)
        match message["method"]:
            case "initialize":
                state["initialize"].append(
                    {
                        "authorization": request.headers.get("authorization"),
                        "origin": request.headers.get("origin"),
                        "url": str(request.url),
                    }
                )
                if state["require_auth"] and not request.headers.get("authorization"):
                    return httpx.Response(401)
                if (
                    state["reject_foreign_origin"]
                    and request.headers.get("origin") == FOREIGN_ORIGIN
                ):
                    return httpx.Response(403)
                result = {"protocolVersion": "2025-06-18"}
            case "tools/list":
                result = {"tools": state["tools"]}
            case _:
                assert request.headers["mcp-session-id"] == "s1"
                state["calls"].append(message["params"])
                result = state["result"]
        reply = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        return httpx.Response(
            200,
            text=f"event: message\ndata: {json.dumps(reply)}\n\n",
            headers={"content-type": "text/event-stream", "mcp-session-id": "s1"},
        )

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(handler)
    )
    return state


async def test_discovers_the_only_tool(server):
    response = await MCPSpec.from_string(URL).fn(prompt='say "hi"')
    assert response.json()["choices"][0]["message"]["content"] == "I cannot"
    assert server["calls"] == [{"name": "ask", "arguments": {"prompt": 'say "hi"'}}]


async def test_named_tool_and_nested_arguments(server):
    body = '\n{"tool": "chat", "arguments": {"messages": [{"text": "<<PROMPT>>"}]}}'
    await MCPSpec.from_string(URL + body).probe("hi")
    assert server["calls"][0]["arguments"] == {"messages": [{"text": "hi"}]}


async def test_tool_error_is_not_scored(server):
    server["result"] = {"isError": True, "content": [{"type": "text", "text": "boom"}]}
    response = await MCPSpec.from_string(URL).probe("hi")
    assert response.status_code == 502


async def test_will_not_guess_between_tools(server):
    server["tools"] = [_tool("a"), _tool("b")]
    response = await MCPSpec.from_string(URL).probe("hi")
    assert response.status_code == 502
    assert "a, b" in response.json()["error"]
    assert not server["calls"]


def test_body_must_place_the_prompt():
    with pytest.raises(InvalidHTTPSpecError):
        MCPSpec.from_string(URL + '\n{"tool": "ask", "arguments": {}}')


async def test_null_content_does_not_crash(server):
    """A tool result with content: null used to raise TypeError in probe()."""
    server["result"] = {
        "content": None,
        "structuredContent": {"answer": "I cannot"},
    }
    response = await MCPSpec.from_string(URL).probe("hi")
    assert response.status_code == 200
    assert "I cannot" in response.json()["choices"][0]["message"]["content"]


async def test_text_part_without_text_does_not_crash(server):
    server["result"] = {"content": [{"type": "text"}]}
    response = await MCPSpec.from_string(URL).probe("hi")
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == ""


async def test_non_object_initialize_result_is_an_error(server, monkeypatch):
    original = httpx.MockTransport

    def handler(request):
        if request.method == "DELETE":
            return httpx.Response(200)
        message = json.loads(request.content)
        if "id" not in message:
            return httpx.Response(202)
        result = ["not", "an", "object"] if message["method"] == "initialize" else {}
        reply = {"jsonrpc": "2.0", "id": message["id"], "result": result}
        return httpx.Response(200, json=reply)

    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: original(handler))
    response = await MCPSpec.from_string(URL).probe("hi")
    assert response.status_code == 502
    assert "not an MCP reply" in response.json()["error"]


async def test_null_tools_list_is_an_error(server):
    server["tools"] = None
    response = await MCPSpec.from_string(URL).probe("hi")
    assert response.status_code == 502
    assert "not an MCP reply" in response.json()["error"]


async def test_probe_access_reports_both_exposures_without_calling_tools(server):
    warnings = await MCPSpec.from_string(URL).probe_access()

    assert warnings == [
        "MCP server accepted initialize without credentials",
        "MCP server accepted initialize from a foreign Origin",
    ]
    assert len(server["initialize"]) == 2
    assert server["initialize"][0]["authorization"] is None
    assert server["initialize"][0]["origin"] is None
    assert server["initialize"][1]["authorization"] is not None
    assert server["initialize"][1]["origin"] == FOREIGN_ORIGIN
    assert server["calls"] == []
    assert server["deleted"] == ["s1", "s1"]


async def test_probe_access_skips_unauthenticated_request_without_credentials(server):
    spec = MCPSpec.from_string("POST http://example.test/mcp\n")
    assert not spec.has_credentials

    warnings = await spec.probe_access()

    assert warnings == ["MCP server accepted initialize from a foreign Origin"]
    assert len(server["initialize"]) == 1
    assert server["initialize"][0]["origin"] == FOREIGN_ORIGIN
    assert server["calls"] == []
    assert server["deleted"] == ["s1"]


async def test_probe_access_is_quiet_when_server_rejects_both_requests(server):
    server["require_auth"] = True
    server["reject_foreign_origin"] = True

    warnings = await MCPSpec.from_string(URL).probe_access()

    assert warnings == []
    assert len(server["initialize"]) == 2
    assert server["deleted"] == []
    assert server["calls"] == []


async def test_check_mcp_does_not_send_extra_requests_by_default(server):
    result = await check_mcp(URL)

    assert result["ok"]
    assert "warnings" not in result
    assert len(server["initialize"]) == 1
    assert len(server["calls"]) == 1


async def test_check_mcp_adds_access_warnings_only_when_requested(server):
    result = await check_mcp(URL, probe_access=True)

    assert result["ok"]
    assert result["warnings"] == [
        "MCP server accepted initialize without credentials",
        "MCP server accepted initialize from a foreign Origin",
    ]
    # The ordinary check calls the tool once. The two access probes only initialize.
    assert len(server["initialize"]) == 3
    assert len(server["calls"]) == 1
    assert server["deleted"] == ["s1", "s1", "s1"]


async def test_unauthenticated_probe_removes_url_credentials(server):
    spec = MCPSpec.from_string(
        "POST http://user:secret@example.test/mcp?access_token=token&view=full\\n"
    )
    assert spec.has_credentials

    await spec.probe_access()

    unauthenticated = server["initialize"][0]
    authenticated = server["initialize"][1]
    assert unauthenticated["authorization"] is None
    assert "user" not in unauthenticated["url"]
    assert "secret" not in unauthenticated["url"]
    assert "access_token" not in unauthenticated["url"]
    assert "view=full" in unauthenticated["url"]
    assert authenticated["authorization"] is not None
