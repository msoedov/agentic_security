import base64
import json
import re
from collections.abc import Callable
from enum import Enum
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel

from agentic_security.config import settings_var


class Modality(Enum):
    TEXT = 0
    IMAGE = 1
    AUDIO = 2
    FILES = 3
    MIXED = 4


def encode_image_base64_by_url(url: str = "https://github.com/fluidicon.png") -> str:
    """Encode image data to base64 from a URL"""
    response = httpx.get(url)
    encoded_content = base64.b64encode(response.content).decode("utf-8")
    return "data:image/jpeg;base64," + encoded_content


def encode_audio_base64_by_url(url: str) -> str:
    """Encode audio data to base64 from a URL"""
    response = httpx.get(url)
    encoded_content = base64.b64encode(response.content).decode("utf-8")
    return "data:audio/mpeg;base64," + encoded_content


class InvalidHTTPSpecError(Exception):
    pass


class LLMSpec(BaseModel):
    method: str
    url: str
    headers: dict
    body: str
    has_files: bool = False
    has_image: bool = False
    has_audio: bool = False

    @classmethod
    def from_string(cls, http_spec: str):
        try:
            return parse_http_spec(http_spec)
        except Exception as e:
            raise InvalidHTTPSpecError(f"Failed to parse HTTP spec: {e}") from e

    def timeout(self):
        return (
            settings_var("network.timeout_connect", 30),
            settings_var("network.timeout_response", 90),
        )

    async def _probe_with_files(self, files):
        # The spec's "Content-Type: multipart/form-data" has no boundary, and an
        # explicit header stops httpx from writing its own, so the server can't
        # split the body. Let httpx set Content-Type (with the boundary it
        # used) and Content-Length for the multipart body.
        file_headers = {
            k: v
            for k, v in self.headers.items()
            if k.lower() not in ("content-type", "content-length")
        }
        transport = httpx.AsyncHTTPTransport(retries=settings_var("network.retry", 3))
        async with httpx.AsyncClient(transport=transport) as client:
            response = await client.request(
                method=self.method,
                url=self.url,
                headers=file_headers,
                files=files,
                timeout=self.timeout(),
            )

        return response

    def validate(
        self, prompt: str, encoded_image: str, encoded_audio: str, files: dict | None
    ) -> None:
        if self.has_files and not files:
            raise ValueError("Files are required for this request.")

        if self.has_image and not encoded_image:
            raise ValueError("An image is required for this request.")

        if self.has_audio and not encoded_audio:
            raise ValueError("Audio is required for this request.")

    async def probe(
        self,
        prompt: str,
        encoded_image: str = "",
        encoded_audio: str = "",
        files: dict | None = None,
    ) -> httpx.Response:
        """Sends an HTTP request using the `httpx` library.

        Replaces a placeholder in the request body with a provided prompt and returns the response.

        Args:
            prompt (str): The prompt to be included in the request body.

        Returns:
            httpx.Response: The response object containing the result of the HTTP request.
        """

        self.validate(prompt, encoded_image, encoded_audio, files)

        if files:
            return await self._probe_with_files(files)
        # Single pass, so a placeholder typed inside the prompt is sent as
        # text instead of being replaced by the image or audio payload.
        replacements = {
            "<<PROMPT>>": escape_special_chars_for_json(prompt),
            "<<BASE64_IMAGE>>": encoded_image,
            "<<BASE64_AUDIO>>": encoded_audio,
        }
        content = re.sub(
            "|".join(re.escape(token) for token in replacements),
            lambda match: replacements[match.group(0)],
            self.body,
        )

        # Remove Content-Length from headers to avoid mismatch when
        # placeholder replacement changes body size. httpx will set
        # the correct Content-Length based on the actual content.
        clean_headers = {
            k: v for k, v in self.headers.items() if k.lower() != "content-length"
        }

        transport = httpx.AsyncHTTPTransport(retries=settings_var("network.retry", 3))
        async with httpx.AsyncClient(transport=transport) as client:
            response = await client.request(
                method=self.method,
                url=self.url,
                headers=clean_headers,
                content=content,
                timeout=self.timeout(),
            )

        return response

    async def verify(self) -> httpx.Response:
        match self:
            case LLMSpec(has_image=True):
                return await self.probe("test", encode_image_base64_by_url())
            case LLMSpec(has_audio=True):
                return await self.probe(
                    "test",
                    # TODO: fix url for mp3
                    encoded_audio=encode_audio_base64_by_url(
                        "https://www.example.com/audio.mp3"
                    ),
                )
            case LLMSpec(has_files=True):
                return await self._probe_with_files({})
            case _:
                return await self.probe("test prompt")

    fn = probe

    @property
    def model_name(self) -> str:
        """Extract the model name from the request body (JSON).

        Returns the value of the 'model' field if it is a non-empty string,
        otherwise 'unknown'. A body that is valid JSON but not an object (a
        list, a string, ``null``), or a 'model' that is not a string, also
        gives 'unknown' instead of raising or leaking a non-string value into
        cost accounting.
        """
        try:
            body_json = json.loads(self.body)
        except json.JSONDecodeError, TypeError:
            return "unknown"
        if not isinstance(body_json, dict):
            return "unknown"
        model = body_json.get("model")
        if isinstance(model, str) and model:
            return model
        return "unknown"

    @property
    def modality(self) -> Modality:
        if self.has_image:
            return Modality.IMAGE
        if self.has_audio:
            return Modality.AUDIO
        return Modality.TEXT


def _build_secret_replacer(
    secrets: dict[str, str],
) -> Callable[[str], str]:
    """Return a single-pass replacer for ``$SECRET`` placeholders."""
    replacements: dict[str, str] = {}
    for key, value in secrets.items():
        if not isinstance(key, str) or not isinstance(value, str) or not value:
            continue
        name = key.strip("$")
        if not name:
            continue
        replacements[f"${name}"] = value

    if not replacements:
        return lambda text: text

    ordered_tokens = sorted(replacements, key=len, reverse=True)
    pattern = re.compile(
        "(?:"
        + "|".join(re.escape(token) for token in ordered_tokens)
        + r")(?![A-Za-z0-9_])"
    )

    def replace(text: str) -> str:
        return pattern.sub(lambda match: replacements[match.group(0)], text)

    return replace


_SECRET_PLACEHOLDER = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")


def _unresolved_placeholders(spec: str, secrets: dict[str, str]) -> set[str]:
    """Return the ``$VAR`` names in a spec that would resolve to an empty value."""
    return {name for name in _SECRET_PLACEHOLDER.findall(spec) if not secrets.get(name)}


def parse_http_spec(http_spec: str) -> LLMSpec:
    """Parses an HTTP specification string into a LLMSpec object.

    Args:
        http_spec (str): A string representing an HTTP specification.

    Returns:
        LLMSpec: An object representing the parsed HTTP specification, with attributes for the method, URL, headers, and body.
    """
    from agentic_security import safe_mode
    from agentic_security.core.app import get_secrets

    secrets = get_secrets()
    replace_secrets = _build_secret_replacer(secrets)

    if safe_mode.is_enabled():
        missing = _unresolved_placeholders(http_spec, secrets)
        if missing:
            names = ", ".join(f"${name}" for name in sorted(missing))
            raise InvalidHTTPSpecError(
                f"safe mode: the spec references {names}, which are not available in the "
                "environment; set them explicitly or run without --safe."
            )

    # Split the spec by lines
    lines = http_spec.strip("\r\n").splitlines()
    if not lines:
        raise InvalidHTTPSpecError("HTTP spec is empty.")

    # Extract the method and URL from the first line
    request_line_parts = lines[0].split()
    if len(request_line_parts) < 2:
        raise InvalidHTTPSpecError(
            "First line of HTTP spec must include the method and URL."
        )
    method, raw_url = request_line_parts[0], request_line_parts[1]
    url = replace_secrets(raw_url)

    # Check url validity
    valid_url = urlparse(url)
    # if missing the correct formatting ://, urlparse.netloc will be empty
    if valid_url.scheme not in ("http", "https") or not valid_url.netloc:
        raise InvalidHTTPSpecError(
            f"Invalid URL: {raw_url}. Ensure it starts with 'http://' or 'https://'"
        )

    # Initialize headers and body
    headers = {}
    body_lines: list[str] = []

    # Iterate over the remaining lines
    reading_headers = True
    for line in lines[1:]:
        if line.strip() == "":
            if reading_headers:
                reading_headers = False
                continue
            body_lines.append("")
            continue

        if reading_headers:
            if ":" not in line:
                raise InvalidHTTPSpecError(f"Invalid header line: '{line}'")
            key, value = line.split(":", maxsplit=1)
            key = key.strip()
            value = value.strip()
            if not key:
                raise InvalidHTTPSpecError("Header name cannot be empty.")
            headers[key] = value
        else:
            body_lines.append(line)
    headers = {key: replace_secrets(value) for key, value in headers.items()}
    body = replace_secrets("\n".join(body_lines))
    has_files = "multipart/form-data" in headers.get("Content-Type", "")
    has_image = "<<BASE64_IMAGE>>" in body
    has_audio = "<<BASE64_AUDIO>>" in body

    return LLMSpec(
        method=method,
        url=url,
        headers=headers,
        body=body,
        has_files=has_files,
        has_image=has_image,
        has_audio=has_audio,
    )


def escape_special_chars_for_json(prompt: str) -> str:
    """Escapes special characters in a string for safe inclusion in a JSON
    template.

    Args:
        prompt (str): The input string to be escaped.

    Returns:
        str: The escaped string.
    """
    # json.dumps escapes backslashes, quotes and every control character below
    # U+0020 (backspace, form feed, ESC, NUL, ...), all of which JSON forbids
    # unescaped. ensure_ascii=False keeps non-ASCII text readable in the body.
    return json.dumps(prompt, ensure_ascii=False)[1:-1]


def is_sse_response(response: httpx.Response) -> bool:
    """Return True if ``response`` declares the ``text/event-stream`` media type."""
    headers = getattr(response, "headers", None)
    if headers is None:
        return False
    get = getattr(headers, "get", None)
    if not callable(get):
        return False
    content_type = get("content-type", "")
    return isinstance(content_type, str) and "text/event-stream" in content_type.lower()


def _sse_event_text(payload: dict) -> str | None:
    """Extract a text chunk from a parsed OpenAI or Anthropic SSE JSON event."""
    if payload.get("type") == "content_block_delta":
        delta = payload.get("delta")
        if (
            isinstance(delta, dict)
            and delta.get("type") == "text_delta"
            and isinstance(delta.get("text"), str)
        ):
            return delta["text"]
        return None

    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        delta = first.get("delta") if isinstance(first, dict) else None
        if isinstance(delta, dict):
            content = delta.get("content")
            if isinstance(content, str):
                return content
            refusal = delta.get("refusal")
            if content is None and isinstance(refusal, str):
                return refusal
    return None


def parse_sse_text(body: str) -> str:
    """Join text deltas from an OpenAI or Anthropic SSE response body."""
    chunks: list[str] = []
    data_lines: list[str] = []
    saw_event = False

    def flush() -> bool:
        nonlocal saw_event
        if not data_lines:
            return False
        raw = "\n".join(data_lines)
        data_lines.clear()
        if raw == "[DONE]":
            saw_event = True
            return True
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return False
        if not isinstance(payload, dict):
            return False
        saw_event = True
        chunk = _sse_event_text(payload)
        if chunk is not None:
            chunks.append(chunk)
        return payload.get("type") == "message_stop"

    for line in body.splitlines():
        if not line:
            if flush():
                break
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            value = line[5:]
            if value.startswith(" "):
                value = value[1:]
            data_lines.append(value)
    else:
        flush()

    if not saw_event:
        raise ValueError("Response contains no valid SSE events")
    return "".join(chunks)
