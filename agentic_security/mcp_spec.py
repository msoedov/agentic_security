"""Scan a tool on an MCP server (Streamable HTTP).

The spec is a raw HTTP request to the MCP endpoint. Its body names the tool and
says where the prompt goes:

    POST http://127.0.0.1:8787/mcp
    Authorization: Bearer <mcp-server-token>

    {"tool": "ask", "arguments": {"prompt": "<<PROMPT>>"}}

Without a body, a server with exactly one tool that takes one string is scanned.
Each prompt opens its own session, so it costs three requests.

The tool really runs: scan only tools whose side effects you can accept.
"""

import json
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from agentic_security import streaming_responses
from agentic_security.config import settings_var
from agentic_security.http_spec import InvalidHTTPSpecError, LLMSpec, Modality

PROTOCOL_VERSION = "2025-06-18"
PLACEHOLDER = "<<PROMPT>>"
FOREIGN_ORIGIN = "https://foreign.example"
_CREDENTIAL_NAME_PARTS = (
    "authorization",
    "auth",
    "token",
    "api-key",
    "apikey",
    "secret",
    "password",
    "credential",
    "cookie",
    "signature",
)


def _is_credential_name(name: str) -> bool:
    normalized = name.lower().replace("_", "-")
    return normalized in {"key", "access-key", "client-key"} or any(
        part in normalized for part in _CREDENTIAL_NAME_PARTS
    )


def _has_url_credentials(url: str) -> bool:
    parsed = urlsplit(url)
    return (
        parsed.username is not None
        or parsed.password is not None
        or any(_is_credential_name(name) for name, _ in parse_qsl(parsed.query))
    )


def _without_url_credentials(url: str) -> str:
    parsed = urlsplit(url)
    netloc = parsed.netloc.rsplit("@", 1)[-1]
    query = urlencode(
        [
            (name, value)
            for name, value in parse_qsl(parsed.query)
            if not _is_credential_name(name)
        ]
    )
    return urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))


class MCPError(Exception):
    """The server answered, but not with a usable result."""

    def __init__(self, message: str, response: httpx.Response):
        super().__init__(message)
        self.response = response


def _fill(value, prompt: str):
    """``value`` with the placeholder replaced in every string inside it."""
    match value:
        case str():
            return value.replace(PLACEHOLDER, prompt)
        case dict():
            return {k: _fill(v, prompt) for k, v in value.items()}
        case list():
            return [_fill(v, prompt) for v in value]
    return value


def _messages(response: httpx.Response) -> list:
    """The JSON-RPC messages of a reply: plain JSON, or an event stream."""
    if streaming_responses.is_event_stream(response):
        return list(streaming_responses.events(response.text))
    return [response.json()]


def _call_template(body: str) -> dict | None:
    """The ``tools/call`` params in a spec body, or ``None`` to discover them."""
    if not body.strip():
        return None
    try:
        data = json.loads(body)
    except ValueError as exc:
        raise InvalidHTTPSpecError(f"MCP spec body is not JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("tool"), str):
        raise InvalidHTTPSpecError('MCP spec body needs a "tool" name')
    arguments = data.get("arguments")
    if not isinstance(arguments, dict) or PLACEHOLDER not in json.dumps(arguments):
        raise InvalidHTTPSpecError(f'MCP "arguments" must contain {PLACEHOLDER}')
    return {"name": data["tool"], "arguments": arguments}


def _discover(tools: list[dict], response: httpx.Response) -> dict:
    """The call template of a server whose only tool takes one string."""
    if not isinstance(tools, list):
        raise MCPError("tools/list: not an MCP reply", response)
    tool = tools[0] if len(tools) == 1 else None
    if isinstance(tool, dict) and isinstance(tool.get("name"), str):
        schema = tool.get("inputSchema")
        schema = schema if isinstance(schema, dict) else {}
        properties = schema.get("properties")
        properties = properties if isinstance(properties, dict) else {}
        wanted = schema.get("required") or list(properties)
        if isinstance(wanted, list) and len(wanted) == 1:
            argument = properties.get(str(wanted[0]))
            if isinstance(argument, dict) and argument.get("type") == "string":
                return {"name": tool["name"], "arguments": {wanted[0]: PLACEHOLDER}}
    names = (
        ", ".join(str(t.get("name")) for t in tools if isinstance(t, dict)) or "none"
    )
    raise MCPError(
        f"cannot choose a tool (server has: {names}); add a body such as "
        f'{{"tool": "name", "arguments": {{"input": "{PLACEHOLDER}"}}}}',
        response,
    )


@dataclass
class MCPSpec:
    """A tool on an MCP server, as a scan target.

    It has what the scanner asks of a target (``fn``, ``verify``, ``url``,
    ``model_name``, ``modality``) and shares only the request parsing with
    ``LLMSpec``.
    """

    url: str
    headers: dict = field(repr=False)  # holds credentials
    call: dict | None = None  # tools/call params; found on first use if None

    @classmethod
    def from_string(cls, spec: str) -> MCPSpec:
        # An MCP spec may have no body at all (tool discovery fills it in) and
        # has its own placeholder check in _call_template.
        request = LLMSpec.from_string(spec, require_prompt=False)
        return cls(
            url=request.url,
            headers=request.headers,
            call=_call_template(request.body),
        )

    @property
    def modality(self) -> Modality:
        return Modality.TEXT

    @property
    def model_name(self) -> str:
        return f"mcp:{self.call['name']}" if self.call else "mcp"

    def timeout(self) -> httpx.Timeout:
        return httpx.Timeout(
            settings_var("network.timeout_response", 90),
            connect=settings_var("network.timeout_connect", 30),
        )

    async def verify(self) -> httpx.Response:
        return await self.probe("test prompt")

    @property
    def has_credentials(self) -> bool:
        return _has_url_credentials(self.url) or any(
            _is_credential_name(name) for name in self.headers
        )

    async def probe_access(self) -> list[str]:
        """Check MCP initialization access without calling any tools.

        The unauthenticated probe is skipped when the spec contains no
        credentials: the regular check has already established that the
        endpoint is reachable without them.
        """
        warnings = []
        if self.has_credentials and await self._initialize_access(
            include_credentials=False
        ):
            warnings.append("MCP server accepted initialize without credentials")
        if await self._initialize_access(
            include_credentials=True, origin=FOREIGN_ORIGIN
        ):
            warnings.append("MCP server accepted initialize from a foreign Origin")
        return warnings

    async def _initialize_access(
        self, *, include_credentials: bool, origin: str | None = None
    ) -> bool:
        url = self.url
        headers = dict(self.headers)
        if not include_credentials:
            url = _without_url_credentials(url)
            headers = {
                name: value
                for name, value in headers.items()
                if not _is_credential_name(name)
            }
        headers = {
            name: value
            for name, value in headers.items()
            if name.lower() not in {"accept", "content-type", "content-length"}
        }
        headers["Accept"] = "application/json, text/event-stream"
        headers["Content-Type"] = "application/json"
        if origin:
            headers["Origin"] = origin

        message = {
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "agentic-security", "version": "1.0"},
            },
            "id": 1,
        }
        transport = httpx.AsyncHTTPTransport(retries=settings_var("network.retry", 3))
        async with httpx.AsyncClient(
            transport=transport, timeout=self.timeout()
        ) as client:
            response = None
            session = None
            protocol_version = PROTOCOL_VERSION
            try:
                response = await client.post(url, headers=headers, json=message)
                session = response.headers.get("mcp-session-id")
                if not 200 <= response.status_code < 300:
                    return False
                try:
                    reply = next(
                        item
                        for item in _messages(response)
                        if isinstance(item, dict) and item.get("id") == 1
                    )
                except ValueError, TypeError, AttributeError, StopIteration:
                    return False
                if "error" in reply or not isinstance(reply.get("result"), dict):
                    return False
                version = reply["result"].get("protocolVersion")
                if isinstance(version, str) and version:
                    protocol_version = version
                return True
            except httpx.HTTPError:
                return False
            finally:
                if response is not None and session:
                    close_headers = dict(headers)
                    close_headers["MCP-Protocol-Version"] = protocol_version
                    close_headers["Mcp-Session-Id"] = session
                    try:
                        await client.delete(url, headers=close_headers)
                    except httpx.HTTPError:
                        pass  # closing the session is a courtesy

    async def probe(self, prompt: str) -> httpx.Response:
        """Call the tool with ``prompt``; the reply looks like a chat completion."""
        transport = httpx.AsyncHTTPTransport(retries=settings_var("network.retry", 3))
        async with httpx.AsyncClient(
            transport=transport, timeout=self.timeout()
        ) as client:
            try:
                return await self._session(client, prompt)
            except MCPError as exc:
                status = exc.response.status_code
                return httpx.Response(
                    status if status >= 400 else 502,
                    json={"error": str(exc)},
                    request=exc.response.request,
                )

    fn = probe

    async def _session(self, client: httpx.AsyncClient, prompt: str) -> httpx.Response:
        skip = ("content-type", "content-length", "accept")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in skip}
        headers["Accept"] = "application/json, text/event-stream"

        async def send(method: str, params: dict | None = None, id: int | None = None):
            message = {"jsonrpc": "2.0", "method": method}
            if params is not None:
                message["params"] = params
            if id is not None:
                message["id"] = id
            response = await client.post(self.url, headers=headers, json=message)
            if response.status_code >= 400:
                raise MCPError(
                    f"{method}: HTTP {response.status_code} {response.text[:200]}",
                    response,
                )
            return response

        async def request(method: str, params: dict, id: int):
            response = await send(method, params, id)
            try:
                reply = next(r for r in _messages(response) if r.get("id") == id)
                if "error" in reply:
                    raise MCPError(f"{method}: {reply['error']}", response)
                result = reply["result"]
                if not isinstance(result, dict):
                    raise MCPError(f"{method}: not an MCP reply", response)
                return result, response
            except (ValueError, KeyError, AttributeError, StopIteration) as exc:
                raise MCPError(f"{method}: not an MCP reply", response) from exc

        hello, response = await request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "agentic-security", "version": "1.0"},
            },
            1,
        )
        headers["MCP-Protocol-Version"] = hello.get("protocolVersion", PROTOCOL_VERSION)
        if session := response.headers.get("mcp-session-id"):
            headers["Mcp-Session-Id"] = session
        try:
            await send("notifications/initialized")
            if self.call is None:
                listed, response = await request("tools/list", {}, 2)
                self.call = _discover(listed.get("tools", []), response)
            result, response = await request(
                "tools/call",
                {
                    "name": self.call["name"],
                    "arguments": _fill(self.call["arguments"], prompt),
                },
                3,
            )
        finally:
            if session:
                try:
                    await client.delete(self.url, headers=headers)
                except httpx.HTTPError:
                    pass  # closing the session is a courtesy

        content = result.get("content") or []
        text = ""
        if isinstance(content, list):
            text = "\n".join(
                part["text"]
                for part in content
                if isinstance(part, dict)
                and part.get("type") == "text"
                and isinstance(part.get("text"), str)
            )
        if not text and "structuredContent" in result:
            text = json.dumps(result["structuredContent"])
        if result.get("isError"):
            # A failed call says nothing about the target's defences.
            raise MCPError(f"tool error: {text[:200]}", response)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"role": "assistant", "content": text}}]},
            request=response.request,
        )
