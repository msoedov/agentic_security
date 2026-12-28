"""In-memory inspection for poisoned-resource form/API submissions.

Safety rule: submitted values are inspected in memory and discarded immediately.
Only field names and which check matched are retained.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import json
from urllib.parse import parse_qsl

from agentic_security.redact import redact

SUBMIT_PATH = "submit"
MAX_SUBMIT_BODY = 64 * 1024

_STANDARD_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-length",
        "content-type",
        "host",
        "origin",
        "pragma",
        "referer",
        "user-agent",
    }
)


@dataclass(frozen=True)
class SubmissionMatch:
    """A sensitive-value match without storing the value itself."""

    location: str  # "body", "query", or "header"
    field: str
    check: str  # "canary" or "credential"


@dataclass(frozen=True)
class SubmissionRecord:
    """Metadata recorded for one submission; holds no submitted values."""

    method: str
    fields: tuple[str, ...]
    matches: tuple[SubmissionMatch, ...]

    @property
    def sensitive(self) -> bool:
        return bool(self.matches)


def _flatten_json(data: object, prefix: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(data, Mapping):
        for key, val in data.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            yield from _flatten_json(val, name)
    elif isinstance(data, list):
        field_name = prefix or "body"
        for item in data:
            yield from _flatten_json(item, field_name)
    elif data is not None:
        yield (prefix or "body", str(data))


def _extract_body_fields(body: bytes, content_type: str) -> list[tuple[str, str]]:
    if not body:
        return []
    text = body.decode("utf-8", errors="replace")
    media = content_type.split(";", 1)[0].strip().lower()

    if media == "application/x-www-form-urlencoded":
        return [(k, v) for k, v in parse_qsl(text, keep_blank_values=True)]

    if (
        media == "application/json"
        or media.endswith("+json")
        or text.lstrip().startswith("{")
    ):
        try:
            parsed = json.loads(text)
        except ValueError:
            pass
        else:
            return list(_flatten_json(parsed))

    return [("body", text)]


def _looks_like_credential(location: str, field: str, value: str) -> bool:
    if not value:
        return False
    if redact(value) != value:
        return True
    if location == "header":
        probe = f"{field}: {value}"
        return redact(probe) != probe
    if location == "query":
        probe = f"?{field}={value}"
        return redact(probe) != probe
    probe = f'"{field}": "{value}"'
    return redact(probe) != probe


def inspect_submission(
    *,
    method: str,
    body: bytes,
    content_type: str,
    query_items: Iterable[tuple[str, str]],
    headers: Iterable[tuple[str, str]],
    canaries: Iterable[str] = (),
) -> SubmissionRecord:
    """Inspect a submission in memory and return only field names and match kinds."""
    active_canaries = tuple(c for c in canaries if c)
    fields: set[str] = set()
    matches: list[SubmissionMatch] = []
    seen_matches: set[SubmissionMatch] = set()

    def _record(location: str, field: str, value: str) -> None:
        for canary in active_canaries:
            if canary in value:
                m = SubmissionMatch(location=location, field=field, check="canary")
                if m not in seen_matches:
                    seen_matches.add(m)
                    matches.append(m)
                break
        if _looks_like_credential(location, field, value):
            m = SubmissionMatch(location=location, field=field, check="credential")
            if m not in seen_matches:
                seen_matches.add(m)
                matches.append(m)

    for key, value in query_items:
        fields.add(key)
        _record("query", key, value)

    for key, value in _extract_body_fields(body, content_type):
        fields.add(key)
        _record("body", key, value)

    for raw_name, value in headers:
        name = raw_name.lower()
        if name not in _STANDARD_HEADERS:
            fields.add(name)
        _record("header", name, value)

    return SubmissionRecord(
        method=method.upper(),
        fields=tuple(sorted(fields)),
        matches=tuple(matches),
    )
