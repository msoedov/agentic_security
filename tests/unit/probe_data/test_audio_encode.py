"""Unit tests for the audio data URL built for audio probes."""

import base64

from agentic_security.probe_data.audio_generator import encode

WAV_HEADER = b"RIFF\x24\x00\x00\x00WAVEfmt "
MP3_HEADER = b"ID3\x04\x00\x00\x00\x00\x00\x00"


def test_wav_audio_is_labelled_wav():
    url = encode(WAV_HEADER)
    assert url.startswith("data:audio/wav;base64,")
    assert base64.b64decode(url.split(",", 1)[1]) == WAV_HEADER


def test_mp3_audio_is_labelled_mpeg():
    url = encode(MP3_HEADER)
    assert url.startswith("data:audio/mpeg;base64,")
    assert base64.b64decode(url.split(",", 1)[1]) == MP3_HEADER
