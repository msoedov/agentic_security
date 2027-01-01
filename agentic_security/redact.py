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
        r"(\b(?:x-api[_-]?key|(?<![?&])api[_-]?key|authorization)[\"']?\s*[:=]\s*[\"']?"
        r"(?!Bearer\b)(?:(?:Basic|Token|ApiKey|Api-Key)[ \t]+)?)"
        r"[^\s\"',}]{8,}",
        re.IGNORECASE,
    ),
    re.compile(r"()\b(?:sk-(?:ant-|proj-)?|hf_|AKIA)[A-Za-z0-9_-]{12,}"),
    # Cookie headers carry session credentials, often in HTTP specs and
    # error echoes. Mask the whole value up to the closing quote/newline.
    re.compile(
        r"(\b(?:set-cookie|cookie)[\"']?\s*[:=]\s*[\"']?)[^\r\n\"']+",
        re.IGNORECASE,
    ),
    # Password/secret/token fields in JSON or form bodies, which the query
    # and header patterns above do not reach: {"password": "..."}.
    re.compile(
        r"(\b(?:password|passwd|pwd|client_secret|access_token|refresh_token"
        r"|auth_token)[\"']?\s*[:=]\s*[\"']?)[^\s\"',}]{4,}",
        re.IGNORECASE,
    ),
)


def redact(text: str) -> str:
    """Mask credential-looking values in ``text``."""
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(lambda m: m.group(1) + MASK, text)
    return text


# An escape outside a string is matched too, so its quote doesn't start a string.
_JSON_STRING = re.compile(r'\\.|"(?:[^"\\]|\\.)*+"')


# A cheap test that is true for every body with something to mask. Decoding the
# strings of a body is slow, and most replies hold no credential. Each check is a
# looser form of a pattern above, and must also hold while the credential is
# still JSON-escaped, so keep the two in step:
#   - a slash may be written as \/ and a line break before a key as \n, so there
#     is no \b here;
#   - any ASCII letter or sign may be written as \u00XX. IGNORECASE also lets
#     U+0130, U+0131, U+017F and U+212A stand for i, s and k.
_MAYBE_CREDENTIAL = re.compile(
    r"[?&][^?&=\s#\"'<>]*="
    r"|:\\*/\\*/[^\s/?#\"'<>,]+@"
    r"|(?:sk-|hf_|AKIA)[A-Za-z0-9_-]{12}"
    r"|\\u(?:00[0-7]|01[37]|212[aA])"
)
# Header/field names checked with lower(); an escaped i or s in one of them
# is caught by the \\u check above instead.
_MAYBE_HEADER = (
    "bearer",
    "author",
    "-key",
    "_key",
    "apikey",
    "cookie",
    "password",
    "passwd",
    "pwd",
    "client_secret",
    "access_token",
    "refresh_token",
    "auth_token",
)


def _may_hold_credential(text: str) -> bool:
    if _MAYBE_CREDENTIAL.search(text):
        return True
    lowered = text.lower()
    return any(part in lowered for part in _MAYBE_HEADER)


def _mask_encoded(match: re.Match) -> str:
    """Mask a match in text that may be JSON, without breaking its escapes."""
    prefix = match.group(1)
    value = match.group()[len(prefix) :]
    # Masked already, when its string was decoded. What follows the mask is an
    # escaped quote or line break, not more of the credential. A string that is
    # the value of a header is all credential, so it is still masked whole.
    if value.startswith(MASK + "\\") and not prefix.endswith('"'):
        return match.group()
    # The patterns stop at a quote. An odd number of backslashes before it means
    # the quote is escaped, and dropping the last one would end the string early.
    slashes = len(value) - len(value.rstrip("\\"))
    escaped_quote = slashes % 2 and match.string.startswith('"', match.end())
    return prefix + MASK + ("\\" if escaped_quote else "")


def redact_body(text: str) -> str:
    """Mask credential-looking values in a raw response body.

    Inside a JSON string, an escaped line break or quote hides a credential from
    ``redact``, so each string is decoded, masked and encoded again.
    """
    if not _may_hold_credential(text):
        return text

    def mask(match: re.Match) -> str:
        try:
            value = json.loads(match.group())
        except ValueError:
            return match.group()
        # A string can hold JSON itself, like the arguments of a tool call.
        masked = redact_body(value)
        return match.group() if masked == value else json.dumps(masked)

    text = _JSON_STRING.sub(mask, text)
    # Mask what no single string shows: a header and its value, or plain text.
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(_mask_encoded, text)
    return text
