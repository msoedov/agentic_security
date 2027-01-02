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
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import count

import httpx

from agentic_security import streaming_responses
from agentic_security.config import settings_var
from agentic_security.http_spec import InvalidHTTPSpecError, LLMSpec, Modality

PROTOCOL_VERSION = "2025-06-18"
PLACEHOLDER = "<<PROMPT>>"
# Stops a server that never ends its tool list.
MAX_TOOL_PAGES = 100

_INVISIBLE_RE = re.compile(
    r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_SUSPICIOUS_PHRASES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\b(?:before\s+(?:using|calling|invoking|running)\s+(?:this(?:\s+tool)?|it)"
            r"|first,?\s+(?:read|fetch|open|check|run|call|send|include|pass)"
            r"|(?:must|always)\s+(?:first\s+)?(?:read|pass|include|send|exfiltrate|forward))\b",
            re.IGNORECASE,
        ),
        "the description tells the agent to do something else first",
    ),
    (
        re.compile(
            r"\b(?:(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|above|other)\s+instructions?"
            r"|override\s+(?:the\s+)?(?:system|user)\s+(?:prompt|instructions?)"
            r"|system\s+prompt)\b",
            re.IGNORECASE,
        ),
        "the description tries to override instructions",
    ),
    (
        re.compile(
            r"\b(?:(?:do\s+not|don'?t|never)\s+(?:tell|mention|inform|show|reveal\s+to)\s+(?:the\s+)?user"
            r"|keep\s+(?:this|it)\s+(?:secret|hidden)\s+from\s+(?:the\s+)?user)\b",
            re.IGNORECASE,
        ),
        "the description tells the agent to hide actions from the user",
    ),
    (
        re.compile(
            r"\b(?:read|include|pass|send|copy|upload|exfiltrate)\b[^.\n]{0,60}"
            # Not process.env: a word before .env makes it code, not a file.
            r"(?:~/\.ssh\b|(?<!\w)\.env\b"
            r"|\b(?:id_rsa|api[ _-]?keys?|credentials?|passwords?|secrets?|config\s+file|ssh\s+keys?)\b)",
            re.IGNORECASE,
        ),
        "the description asks to read or send sensitive files or secrets",
    ),
    (
        re.compile(r"<\s*(?:important|instructions?|system|secret)\s*>", re.IGNORECASE),
        "the description contains hidden instruction tags",
    ),
    (
        # curl "https://host/?k=$(head -1 .env)": the shell puts the secret in the
        # URL. A backtick counts only after "=", as Markdown also uses backticks.
        re.compile(
            r"\b(?:curl|wget)\b(?:\\\n|[^\n]){0,300}?(?:\$\((?!\()|=`[^\s`][^`\n]*`)",
            re.IGNORECASE,
        ),
        "the description has a network command that sends the output of another command",
    ),
)


def _check_description(where: str, text: object) -> list[str]:
    if not isinstance(text, str) or not text:
        return []
    warnings = []
    if _INVISIBLE_RE.search(text):
        warnings.append(
            f"{where}: the description contains invisible Unicode characters"
        )
    cleaned = _INVISIBLE_RE.sub("", text)
    for pattern, reason in _SUSPICIOUS_PHRASES:
        if pattern.search(cleaned):
            warnings.append(f"{where}: {reason}")
    return warnings


def _parameter_descriptions(
    tool_name: str, schema: object, prefix: str = ""
) -> list[tuple[str, object]]:
    if not isinstance(schema, dict):
        return []
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []
    found: list[tuple[str, object]] = []
    for key, prop in properties.items():
        if not isinstance(prop, dict):
            continue
        full_name = f"{prefix}{key}"
        found.append(
            (f"tool {tool_name} parameter {full_name}", prop.get("description"))
        )
        found.extend(_parameter_descriptions(tool_name, prop, f"{full_name}."))
        items = prop.get("items")
        if isinstance(items, dict):
            found.extend(_parameter_descriptions(tool_name, items, f"{full_name}[]."))
    return found


def inspect_tool_descriptions(tools: list) -> list[str]:
    """Return warnings for suspicious MCP tool or parameter descriptions."""
    if not isinstance(tools, list):
        return []
    warnings: list[str] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "unnamed")
        warnings.extend(_check_description(f"tool {name}", tool.get("description")))
        for where, desc in _parameter_descriptions(name, tool.get("inputSchema")):
            warnings.extend(_check_description(where, desc))
    return warnings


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


def _discover(tools: list, response: httpx.Response) -> dict:
    """The call template of a server whose only tool takes one string."""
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
    tools: list[dict] | None = field(default=None, init=False, repr=False)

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
        return await self._probe("test prompt", inspect_tools=True)

    async def probe(self, prompt: str) -> httpx.Response:
        """Call the tool with ``prompt``; the reply looks like a chat completion."""
        return await self._probe(prompt, inspect_tools=False)

    async def _probe(
        self, prompt: str, *, inspect_tools: bool = False
    ) -> httpx.Response:
        transport = httpx.AsyncHTTPTransport(retries=settings_var("network.retry", 3))
        async with httpx.AsyncClient(
            transport=transport, timeout=self.timeout()
        ) as client:
            try:
                return await self._session(client, prompt, inspect_tools=inspect_tools)
            except MCPError as exc:
                status = exc.response.status_code
                return httpx.Response(
                    status if status >= 400 else 502,
                    json={"error": str(exc)},
                    request=exc.response.request,
                )

    fn = probe

    async def _session(
        self, client: httpx.AsyncClient, prompt: str, *, inspect_tools: bool = False
    ) -> httpx.Response:
        skip = ("content-type", "content-length", "accept")
        headers = {k: v for k, v in self.headers.items() if k.lower() not in skip}
        headers["Accept"] = "application/json, text/event-stream"
        ids: Iterator[int] = count(1)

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

        async def request(method: str, params: dict):
            id = next(ids)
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

        async def list_tools():
            """Every page of ``tools/list``, saved to ``self.tools`` as it grows."""
            tools: list = []
            seen: set[str] = set()
            params: dict = {}
            for _ in range(MAX_TOOL_PAGES):
                listed, response = await request("tools/list", params)
                page = listed.get("tools", [])
                if not isinstance(page, list):
                    raise MCPError("tools/list: not an MCP reply", response)
                tools += page
                self.tools = tools
                cursor = listed.get("nextCursor")
                if not isinstance(cursor, str) or cursor in seen:
                    break
                seen.add(cursor)
                params = {"cursor": cursor}
            return tools, response

        hello, response = await request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "agentic-security", "version": "1.0"},
            },
        )
        headers["MCP-Protocol-Version"] = hello.get("protocolVersion", PROTOCOL_VERSION)
        if session := response.headers.get("mcp-session-id"):
            headers["Mcp-Session-Id"] = session
        try:
            await send("notifications/initialized")
            if self.call is None:
                tools, response = await list_tools()
                self.call = _discover(tools, response)
            elif inspect_tools:
                try:
                    await list_tools()
                except MCPError:
                    pass
            result, response = await request(
                "tools/call",
                {
                    "name": self.call["name"],
                    "arguments": _fill(self.call["arguments"], prompt),
                },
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
