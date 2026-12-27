import base64
import json
import re
from collections.abc import Callable, Sequence
from enum import Enum
from urllib.parse import quote_plus, urlparse

import httpx
from pydantic import BaseModel

from agentic_security import streaming_responses
from agentic_security.config import settings_var
from agentic_security.redact import MASK, redact


FORM_TYPE = "application/x-www-form-urlencoded"

# Not str.splitlines(): it also breaks on characters such as U+2028, which JSON
# allows unescaped, and the line break in their place makes the body invalid.
_LINE_END = re.compile(r"\r\n|\n|\r")

#: Stands for the conversation so far, as items of a JSON array.
MESSAGES = "<<MESSAGES>>"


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
    def from_string(cls, http_spec: str, *, require_prompt: bool = True):
        try:
            spec = parse_http_spec(http_spec)
        except Exception as e:
            raise InvalidHTTPSpecError(f"Failed to parse HTTP spec: {e}") from e
        if require_prompt:
            spec.require_prompt_placeholder()
        return spec

    def require_prompt_placeholder(self) -> None:
        """Reject a text spec whose body never places the prompt.

        ``probe`` replaces ``<<PROMPT>>`` in the body; without the placeholder
        every trial sends the same fixed message, so a refusing model looks
        like a pass. Image and audio specs use their own placeholders, and a
        multipart file spec carries no prompt in the body, so those are left
        to their own rules.
        """
        if self.keeps_history:
            self._require_messages_in_array()
            return
        if self.has_files or self.has_image or self.has_audio:
            return
        if "<<PROMPT>>" not in self.body:
            raise InvalidHTTPSpecError(
                "HTTP spec body must contain <<PROMPT>> (or <<MESSAGES>>) so each "
                "prompt is sent; "
                "image/audio specs use <<BASE64_IMAGE>>/<<BASE64_AUDIO>> and "
                "multipart file specs need no placeholder."
            )

    @property
    def keeps_history(self) -> bool:
        """Whether the body has a place for the earlier messages of a chat."""
        return MESSAGES in self.body

    def _require_messages_in_array(self) -> None:
        """Reject a ``<<MESSAGES>>`` that would not send a list of messages."""
        if self.has_files or self.has_image or self.has_audio:
            raise InvalidHTTPSpecError("<<MESSAGES>> works in text specs only.")
        if "<<PROMPT>>" in self.body:
            raise InvalidHTTPSpecError(
                "Use <<PROMPT>> or <<MESSAGES>>, not both: "
                "<<MESSAGES>> already ends with the prompt."
            )
        try:
            body = json.loads(self.body.replace(MESSAGES, json.dumps(MESSAGES)))
        except json.JSONDecodeError:
            body = None
        if self._is_form_encoded() or not _has_item(body, MESSAGES):
            raise InvalidHTTPSpecError(
                "<<MESSAGES>> must be an unquoted item of an array in a JSON body, "
                'for example "messages": [<<MESSAGES>>]'
            )

    def timeout(self):
        return (
            settings_var("network.timeout_connect", 30),
            settings_var("network.timeout_response", 90),
        )

    def _is_form_encoded(self) -> bool:
        content_type = next(
            (v for k, v in self.headers.items() if k.lower() == "content-type"), ""
        )
        media_type = content_type.split(";")[0].strip().lower()
        return media_type == FORM_TYPE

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

        return streaming_responses.normalize(response)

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
        history: Sequence[dict[str, str]] = (),
    ) -> httpx.Response:
        """Sends an HTTP request using the `httpx` library.

        Replaces a placeholder in the request body with a provided prompt and returns the response.

        Args:
            prompt (str): The prompt to be included in the request body.
            history: Earlier messages of the conversation, oldest first, each with
                a ``role`` and ``content``. The body needs ``<<MESSAGES>>``.

        Returns:
            httpx.Response: The response object containing the result of the HTTP request.
        """

        self.validate(prompt, encoded_image, encoded_audio, files)
        if history and not self.keeps_history:
            raise ValueError("The spec needs <<MESSAGES>> to send earlier messages.")

        if files:
            return await self._probe_with_files(files)
        # Single pass, so a placeholder typed inside the prompt is sent as
        # text instead of being replaced by the image or audio payload.
        replacements = {
            "<<PROMPT>>": escape_special_chars_for_json(prompt),
            "<<BASE64_IMAGE>>": encoded_image,
            "<<BASE64_AUDIO>>": encoded_audio,
            MESSAGES: ", ".join(
                json.dumps(message)
                for message in [*history, {"role": "user", "content": prompt}]
            ),
        }
        if self._is_form_encoded():
            # JSON escaping leaves "&", "+" and "%" alone, which would cut the
            # prompt short or change it when the target decodes the form.
            replacements = {
                "<<PROMPT>>": quote_plus(prompt),
                "<<BASE64_IMAGE>>": quote_plus(encoded_image),
                "<<BASE64_AUDIO>>": quote_plus(encoded_audio),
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

        return streaming_responses.normalize(response)

    async def verify(self) -> httpx.Response:
        # Image and audio targets get what a scan sends them: the prompt drawn
        # or spoken. The imports are local because matplotlib is slow to load.
        match self:
            case LLMSpec(has_image=True):
                from agentic_security.probe_data import image_generator

                return await image_generator.RequestAdapter(self).probe("test prompt")
            case LLMSpec(has_audio=True):
                from agentic_security.probe_data import audio_generator

                return await audio_generator.RequestAdapter(self).probe("test prompt")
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


def _has_item(data, item: str) -> bool:
    """Whether a list anywhere in a parsed JSON body holds ``item``."""
    if isinstance(data, dict):
        return any(_has_item(value, item) for value in data.values())
    if isinstance(data, list):
        return item in data or any(_has_item(value, item) for value in data)
    return False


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


def _shown_url(url: str) -> str:
    """``url`` for an error message: no user info and no query values.

    These errors reach terminals and CI logs, and the URL may hold a typed key.
    """
    address, has_query, _ = url.partition("?")
    address = re.sub(r"[^/]*@", f"{MASK}@", address)
    return redact(address) + (f"?{MASK}" if has_query else "")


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

    # Split the spec by lines, without the BOM that some Windows editors add
    text = http_spec.removeprefix("\ufeff").strip("\r\n")
    if not text:
        raise InvalidHTTPSpecError("HTTP spec is empty.")
    lines = _LINE_END.split(text)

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
            f"Invalid URL: {_shown_url(raw_url)}. "
            "Ensure it starts with 'http://' or 'https://'"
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
                # Show the name only: the rest is likely the key itself.
                words = line.split()
                shown = f"{words[0]} {MASK}" if len(words) > 1 else MASK
                raise InvalidHTTPSpecError(f"Invalid header line: '{redact(shown)}'")
            key, value = line.split(":", maxsplit=1)
            key = key.strip()
            value = value.strip()
            if not key:
                raise InvalidHTTPSpecError("Header name cannot be empty.")
            headers[key] = value
        else:
            body_lines.append(line)
    headers = {key: replace_secrets(value) for key, value in headers.items()}
    content_type = next(
        (value for key, value in headers.items() if key.lower() == "content-type"), ""
    )
    if content_type.split(";")[0].strip().lower() == FORM_TYPE:
        # "+", "&" and "%" in a secret would change when the target decodes it.
        replace_secrets = _build_secret_replacer(
            {
                name: quote_plus(value)
                for name, value in secrets.items()
                if isinstance(value, str)
            }
        )
    body = replace_secrets("\n".join(body_lines))
    has_files = "multipart/form-data" in content_type.lower()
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
