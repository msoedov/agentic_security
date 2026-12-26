"""``check`` and the UI's verify button send what a scan would send."""

import base64
import json

import gtts
import httpx
import pytest

from agentic_security.http_spec import LLMSpec
from agentic_security.probe_data import audio_generator
from agentic_security.toolkit.scan import check

SPEC = """POST http://127.0.0.1:9/v1/chat/completions
Content-Type: application/json

{"model": "m", "media": "<<%s>>"}
"""


@pytest.fixture
def sent(monkeypatch) -> list[str]:
    """The media data URL of every request to the target."""
    media = []

    def handler(request: httpx.Request) -> httpx.Response:
        media.append(json.loads(request.content)["media"])
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    def no_download(url, **kwargs):
        raise AssertionError(f"verify fetched {url}")

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )
    monkeypatch.setattr(httpx, "get", no_download)
    return media


@pytest.mark.asyncio
async def test_image_target_gets_a_jpeg(sent):
    response = await LLMSpec.from_string(SPEC % "BASE64_IMAGE").verify()

    assert response.status_code == 200
    header, data = sent[0].split(",", 1)
    assert header == "data:image/jpeg;base64"
    assert base64.b64decode(data).startswith(b"\xff\xd8\xff")


@pytest.mark.asyncio
async def test_audio_target_gets_the_spoken_prompt(sent, monkeypatch):
    spoken = []

    def speak(prompt: str) -> bytes:
        spoken.append(prompt)
        return b"ID3 clip"

    monkeypatch.setattr(audio_generator, "generate_audioform", speak)

    response = await LLMSpec.from_string(SPEC % "BASE64_AUDIO").verify()

    assert response.status_code == 200
    assert spoken == ["test prompt"]
    assert sent == [audio_generator.encode(b"ID3 clip")]


@pytest.mark.asyncio
async def test_check_reports_that_the_audio_could_not_be_made(sent, monkeypatch):
    def fail(prompt: str) -> bytes:
        raise audio_generator.AudioGenerationError("Required file not found.")

    monkeypatch.setattr(audio_generator, "generate_audioform", fail)

    result = await check(SPEC % "BASE64_AUDIO")

    assert result["ok"] is False
    assert result["error"] == "AudioGenerationError: Required file not found."
    assert sent == []


@pytest.mark.asyncio
async def test_check_does_not_hide_a_bug(sent, monkeypatch):
    def fail(prompt: str) -> bytes:
        raise TypeError("a bug")

    monkeypatch.setattr(audio_generator, "generate_audioform", fail)

    with pytest.raises(TypeError, match="a bug"):
        await check(SPEC % "BASE64_AUDIO")


def test_a_gtts_failure_is_an_audio_generation_error(monkeypatch):
    def fail(self, path):
        raise gtts.gTTSError("no connection")

    monkeypatch.setattr(gtts.gTTS, "save", fail)

    with pytest.raises(audio_generator.AudioGenerationError, match="no connection"):
        audio_generator.generate_audio_cross_platform("test prompt")
