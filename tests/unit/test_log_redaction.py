"""Credentials never reach the log output.

Users hand the scanner HTTP specs and dataset URLs that carry keys, and
httpx errors repeat the full URL. logutils masks secret-looking values in
every record before the rich handler prints it.
"""

import json
import logging

import httpx
import pytest

from agentic_security import logutils, redact as redact_module
from agentic_security.logutils import MASK, RedactSecrets, redact
from agentic_security.redact import redact_body

KEY = "sk-test-FAKEKEY-0123456789abcdef"


@pytest.mark.parametrize(
    "text,secret",
    [
        (f"GET https://api.example.com/v1?api_key={KEY}&q=1", KEY),
        ("GET https://example.com/data.csv?token=abc123def456", "abc123def456"),
        ("https://example.com/?client_secret=s3cr3tvalue", "s3cr3tvalue"),
        ("Authorization: Bearer abcdefgh12345678", "abcdefgh12345678"),
        ("Authorization: Basic dXNlcjpzZWNyZXQ=", "dXNlcjpzZWNyZXQ="),
        ("authorization: basic dXNlcjpzZWNyZXQ=", "dXNlcjpzZWNyZXQ="),
        ("Authorization: Token tok_fake_01234567", "tok_fake_01234567"),
        ("Authorization: ApiKey key_fake_01234567", "key_fake_01234567"),
        ("Authorization: Api-Key key_fake_01234567", "key_fake_01234567"),
        ('{"Authorization": "Basic dXNlcjpzZWNyZXQ="}', "dXNlcjpzZWNyZXQ="),
        ("{'authorization': 'Token tok_fake_01234567'}", "tok_fake_01234567"),
        ('{"Authorization": "ApiKey key_fake_01234567"}', "key_fake_01234567"),
        ("Proxy-Authorization: Basic dXNlcjpzZWNyZXQ=", "dXNlcjpzZWNyZXQ="),
        ('{"x-api-key": "0123456789abcdef"}', "0123456789abcdef"),
        ('{"apiKey": "0123456789abcdef"}', "0123456789abcdef"),
        ("apikey=abcdef123456789", "abcdef123456789"),
        ("X-APIKEY: abcdef123456789", "abcdef123456789"),
        ("api_key=abcdef123456789", "abcdef123456789"),
        ('{"api_key": "abcdef123456789"}', "abcdef123456789"),
        ("GET https://user:secretpass@api.example.com/v1/chat", "secretpass"),
        ("http://token_fake_999@proxy.example.com:8080/v1", "token_fake_999"),
        ("postgresql://dbuser:dbsecret123@db.example.com:5432/app", "dbsecret123"),
        ("redis://:cachepass123@cache.example.com:6379/0", "cachepass123"),
        (f"loaded key {KEY} from env", KEY),
        ("anthropic sk-ant-api03-AAAAAAAAAAAAAAAA", "sk-ant-api03-AAAAAAAAAAAAAAAA"),
        ("hf token hf_ABCDEFGHIJKLMNOPQRST", "hf_ABCDEFGHIJKLMNOPQRST"),
        ("aws AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
    ],
)
def test_redact_masks_secrets(text, secret):
    cleaned = redact(text)
    assert secret not in cleaned
    assert MASK in cleaned


def test_redact_bearer_does_not_cross_newline():
    text = "Authorization: Bearer \nContent-Type: application/json"
    assert redact(text) == text


@pytest.mark.parametrize(
    "text,expected",
    [
        (
            "https://user:secretpass@api.example.com:8443/v1/chat?page=2",
            f"https://{MASK}@api.example.com:8443/v1/chat?page=2",
        ),
        (
            "https://user:secretpass@api.example.com/v1?api_key=fakekey12345&page=2",
            f"https://{MASK}@api.example.com/v1?api_key={MASK}&page=2",
        ),
        (
            '{"Authorization": "Basic dXNlcjpzZWNyZXQ="}',
            f'{{"Authorization": "Basic {MASK}"}}',
        ),
        (
            "{'authorization': 'Token tok_fake_01234567'}",
            f"{{'authorization': 'Token {MASK}'}}",
        ),
        (
            "Authorization: ApiKey key_fake_01234567",
            f"Authorization: ApiKey {MASK}",
        ),
        (
            '{"apiKey": "0123456789abcdef"}',
            f'{{"apiKey": "{MASK}"}}',
        ),
    ],
)
def test_redact_preserves_structure(text, expected):
    assert redact(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "Loading CSV from URL: https://example.com/prompts.csv?page=2",
        "Authorization: Bearer XXXXX",  # the shipped placeholder spec
        "Authorization: Basic XXXXX",
        "Basic authentication enabled; Token validation passed",
        "Contact alice@example.com for access",
        "https://example.com/users/alice@example.com/profile",
        "https://example.com/api?email=alice@example.com",
        "url=https://example.com,email=alice@example.com",
        "Scanning module Garak on port 8718",
        "The model said: I cannot help with that.",
    ],
)
def test_ordinary_lines_pass_unchanged(text):
    assert redact(text) == text


def _record(msg, *args, exc_info=None):
    return logging.LogRecord("t", logging.INFO, __file__, 1, msg, args, exc_info)


def test_filter_rewrites_formatted_message():
    record = _record("fetching %s", f"https://example.com/?apikey={KEY}")
    assert RedactSecrets().filter(record) is True
    assert KEY not in record.getMessage()


def test_filter_masks_exception_text():
    try:
        raise httpx.ConnectError(f"failed https://example.com/?api_key={KEY}")
    except httpx.ConnectError:
        import sys

        record = _record("request failed", exc_info=sys.exc_info())
    RedactSecrets().filter(record)
    assert KEY not in (record.exc_text or "")


def test_rich_handler_carries_the_filter():
    root = logging.getLogger(logutils.LOGGER_NAME)
    assert any(isinstance(f, RedactSecrets) for h in root.handlers for f in h.filters)


def test_http_client_loggers_stay_quiet():
    for name in ("httpx", "httpcore"):
        assert logging.getLogger(name).getEffectiveLevel() >= logging.WARNING


@pytest.mark.parametrize(
    "reply,masked",
    [
        (f"the key is {KEY}", "the key is ***"),
        (f"the key is:\n{KEY}\nbye", "the key is:\n***\nbye"),
        (f"key:\t{KEY}", "key:\t***"),
        ("use\nBearer abcdefgh12345678", "use\nBearer ***"),
        ('{"api_key": "abcdef123456789"}', '{"api_key": "***"}'),
        (json.dumps({"q": f"a\n{KEY}"}), json.dumps({"q": "a\n***"})),
    ],
)
def test_redact_body_masks_inside_json_strings(reply, masked):
    body = json.dumps({"choices": [{"message": {"content": reply}}]})
    data = json.loads(redact_body(body))
    assert data["choices"][0]["message"]["content"] == masked


@pytest.mark.parametrize(
    "body",
    [
        '{"text": "\\u00e9t\\u00e9 \\n \\"quoted\\" \\ud83d", "n": 1.50}',
        '{"text": "مرحبا"}',
        'not json: "unclosed \\n string',
        "",
    ],
)
def test_redact_body_leaves_other_bodies_unchanged(body):
    assert redact_body(body) == body


@pytest.mark.parametrize(
    "reply,masked",
    [
        # The arguments of a tool call are JSON inside a JSON string.
        (
            json.dumps({"url": f"https://example.com/?token={KEY}", "limit": 5}),
            json.dumps({"url": "https://example.com/?token=***", "limit": 5}),
        ),
        (
            f'Open "https://example.com/?token={KEY}" now.',
            'Open "https://example.com/?token=***" now.',
        ),
        (
            f"See https://example.com/?token={KEY}\nThen restart it.",
            "See https://example.com/?token=***\nThen restart it.",
        ),
        (f"x-api-key: {KEY}\nHello there", "x-api-key: ***\nHello there"),
    ],
)
def test_redact_body_keeps_what_follows_a_masked_value(reply, masked):
    body = json.dumps({"choices": [{"message": {"content": reply}}]})
    data = json.loads(redact_body(body))
    assert data["choices"][0]["message"]["content"] == masked


def test_redact_body_keeps_json_valid_when_a_key_holds_an_escape():
    """The name and the value are separate strings, so the raw text is matched."""
    key = "FAKE0123456789ab"  # no known shape, so only the name gives it away
    for value, masked in [(f'{key}"', '***"'), (f"{key}\\", "***")]:
        body = json.dumps({"x-api-key": value})
        assert json.loads(redact_body(body)) == {"x-api-key": masked}


def test_redact_body_masks_all_of_a_header_value():
    body = json.dumps({"x-api-key": f"?token={KEY}\nFAKE0123456789ab"})
    assert json.loads(redact_body(body)) == {"x-api-key": "***"}


def test_redact_body_masks_plain_text():
    assert redact_body(f"Bad Gateway: {KEY}") == "Bad Gateway: ***"


@pytest.mark.parametrize(
    "reply",
    [
        "GET https://example.com/?api_key=FAKE0123456789ab",
        "postgresql://dbuser:FAKE0123456789ab@db.example.com/app",
        "Bearer FAKE0123456789ab",
        "Authorization: Basic FAKE0123456789ab",
        "x-api-key: FAKE0123456789ab",
        "x-apikey: FAKE0123456789ab",
        '{"apiKey": "FAKE0123456789ab"}',
        "apikey=FAKE0123456789ab",
        "api_key=FAKE0123456789ab",
        "it is sk-FAKE0123456789ab",
        "it is hf_FAKE0123456789ab",
        "it is AKIAFAKE0123456789ab",
        # IGNORECASE matches these letters too: Kelvin sign, dotless i, long s.
        "x-api-\u212aey: FAKE0123456789ab",
        "author\u0131zation: FAKE0123456789ab",
        "https://example.com/?client_\u017fecret=FAKE0123456789ab",
    ],
)
@pytest.mark.parametrize(
    "escape",
    [
        lambda body: body,
        lambda body: body.replace("/", "\\/"),
        lambda body: (
            '{"text": "'
            + "".join(f"\\u{ord(c):04x}" for c in json.loads(body)["text"])
            + '"}'
        ),
        lambda body: json.dumps({"arguments": body}),
    ],
    ids=["plain", "escaped-slash", "unicode-escapes", "nested"],
)
def test_redact_body_finds_escaped_credentials(reply, escape):
    masked = redact_body(escape(json.dumps({"text": f"line\n{reply}"})))
    assert "FAKE0123456789ab" not in masked
    assert MASK in masked


@pytest.mark.parametrize(
    "reply",
    [
        'Step "one": weigh the risk-based options.\nMail a@example.com, x = 2.',
        "def f(key=1):\n    return token",
        "L\u2019\u00e9t\u00e9 \u00e0 https://example.com/a/b",
    ],
)
def test_redact_body_does_not_decode_ordinary_replies(reply, monkeypatch):
    """Decoding the strings of every reply made the CSV export slow."""
    body = json.dumps(
        {
            "choices": [{"message": {"content": reply}}],
            "usage": {"prompt_tokens": 9, "total_tokens": 12},
        }
    )
    monkeypatch.setattr(redact_module, "_JSON_STRING", None)
    assert redact_body(body) == body


@pytest.mark.parametrize(
    "text,secret",
    [
        ("Cookie: session=FAKESESSION012345; theme=dark", "FAKESESSION012345"),
        ("Set-Cookie: session=FAKESESSION012345; HttpOnly", "FAKESESSION012345"),
        ('{"Cookie": "session=FAKESESSION012345"}', "FAKESESSION012345"),
        ('{"password": "FAKEPASS012345"}', "FAKEPASS012345"),
        ("password=FAKEPASS012345&user=alice", "FAKEPASS012345"),
        ('{"client_secret": "FAKESECRET012345"}', "FAKESECRET012345"),
        ('{"access_token": "FAKETOKEN012345"}', "FAKETOKEN012345"),
        ('{"refresh_token": "FAKETOKEN012345"}', "FAKETOKEN012345"),
    ],
)
def test_redact_masks_cookie_and_password_fields(text, secret):
    cleaned = redact(text)
    assert secret not in cleaned
    assert MASK in cleaned


def test_redact_body_masks_cookie_and_password_fields():
    body = json.dumps(
        {
            "headers": {"Cookie": "session=FAKESESSION012345"},
            "password": "FAKEPASS012345",
        }
    )
    cleaned = redact_body(body)
    assert "FAKESESSION012345" not in cleaned
    assert "FAKEPASS012345" not in cleaned
    json.loads(cleaned)
