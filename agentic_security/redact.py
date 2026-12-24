"""Mask credentials in text before it is logged or written to a file."""

import json
import re

MASK = "***"

# Users hand the scanner URLs and HTTP specs that carry credentials, and
# httpx errors repeat the full URL. Mask secret-looking values before any
# record reaches a handler:
#   ?api_key=...  &token=...  &client_secret=...  &password=...
#   scheme://user:pass@host/...   scheme://token@host/...
#   Authorization: Bearer/Basic/Token/ApiKey ...   x-api-key: ...
#   sk-..., sk-ant-..., hf_..., AKIA... shaped keys anywhere in the text
_SECRET_PATTERNS = (
    re.compile(
        r"([?&][^=&\s#\"'<>]*(?:key|token|secret|password)[^=&\s#\"'<>]*=)"
        r"[^&\s#\"'<>]+",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b([a-zA-Z][a-zA-Z0-9+.-]{0,15}://)[^\s/?#\"'<>,]+(?=@[^\s/?#\"'<>,@])"
    ),
    re.compile(r"(\bBearer[ \t]+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    re.compile(
        r"(\b(?:x-api-key|api-key|(?<![?&])api_key|authorization)[\"']?\s*[:=]\s*[\"']?"
        r"(?!Bearer\b)(?:(?:Basic|Token|ApiKey|Api-Key)[ \t]+)?)"
        r"[^\s\"',}]{8,}",
        re.IGNORECASE,
    ),
    re.compile(r"()\b(?:sk-(?:ant-|proj-)?|hf_|AKIA)[A-Za-z0-9_-]{12,}"),
)


def redact(text: str) -> str:
    """Mask credential-looking values in ``text``."""
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda m: m.group(1) + MASK, text)
    return text


# An escape outside a string is matched too, so its quote doesn't start a string.
_JSON_STRING = re.compile(r'\\.|"(?:[^"\\]|\\.)*+"')


def redact_body(text: str) -> str:
    """Mask credential-looking values in a raw response body.

    Inside a JSON string, an escaped line break or quote hides a credential from
    ``redact``, so each string is decoded, masked and encoded again.
    """

    def mask(match: re.Match) -> str:
        try:
            value = json.loads(match.group())
        except ValueError:
            return match.group()
        # A string can hold JSON itself, like the arguments of a tool call.
        masked = redact_body(value)
        return match.group() if masked == value else json.dumps(masked)

    return redact(_JSON_STRING.sub(mask, text))
