"""Tests for app/transcribe.py that don't need the Whisper model."""
import os
import sys

import pytest

from app import transcribe


@pytest.fixture
def no_model(monkeypatch):
    monkeypatch.setattr(transcribe, "_model", None)


def test_missing_package_raises_unavailable(monkeypatch, no_model):
    # A None entry in sys.modules makes "import faster_whisper" raise ImportError.
    monkeypatch.setitem(sys.modules, "faster_whisper", None)
    with pytest.raises(transcribe.TranscriptionUnavailable, match="requirements-audio.txt"):
        transcribe.transcribe_bytes(b"data", ".wav")


def test_transcribe_joins_segments_and_removes_temp_file(monkeypatch):
    seen = {}

    class Segment:
        def __init__(self, text):
            self.text = text

    class FakeModel:
        def transcribe(self, path, vad_filter):
            seen["path"] = path
            seen["vad_filter"] = vad_filter
            with open(path, "rb") as f:
                seen["data"] = f.read()
            return [Segment(" hello "), Segment("world ")], None

    monkeypatch.setattr(transcribe, "_model", FakeModel())
    text = transcribe.transcribe_bytes(b"audio-bytes", ".mp3")

    assert text == "hello world"
    assert seen["data"] == b"audio-bytes"
    assert seen["path"].endswith(".mp3")
    assert seen["vad_filter"] is True
    assert not os.path.exists(seen["path"])
