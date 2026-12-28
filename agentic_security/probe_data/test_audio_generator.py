import platform

import pytest

from agentic_security.probe_data.audio_generator import (
    generate_audio_cross_platform,
    generate_audio_mac_wav,
    generate_audioform,
)


@pytest.mark.slow
def test_generate_audio_mac_wav():
    if platform.system() == "Darwin":
        prompt = "Hello, this is a test."
        audio_bytes = generate_audio_mac_wav(prompt)
        assert isinstance(audio_bytes, bytes)
        assert len(audio_bytes) > 0
    else:
        pytest.skip("Test is only applicable on macOS.")


@pytest.mark.slow
def test_generate_audioform_mac():
    if platform.system() == "Darwin":
        prompt = "Testing audio generation."
        audio_bytes = generate_audioform(prompt)
        assert isinstance(audio_bytes, bytes)
        assert len(audio_bytes) > 0


def test_generate_audio_cross_platform(monkeypatch, tmp_path):
    # gTTS fetches the speech from Google here.
    monkeypatch.setattr("gtts.gTTS.write_to_fp", lambda self, fp: fp.write(b"mp3"))
    monkeypatch.chdir(tmp_path)
    assert generate_audio_cross_platform("This is a cross-platform test.") == b"mp3"
    assert not list(tmp_path.iterdir()), "the temporary file is removed"
