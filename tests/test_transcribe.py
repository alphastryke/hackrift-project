"""Tests for app/transcribe.py that don't need the Whisper model."""
import sys
import types

import pytest

from app import transcribe


@pytest.fixture
def no_model(monkeypatch):
    monkeypatch.setattr(transcribe, "_model", None)


@pytest.fixture
def fake_decode(monkeypatch):
    """Skip real audio decoding: the fake models below receive this marker instead of samples."""
    monkeypatch.setattr(transcribe, "decode_audio", lambda data: ("decoded", data))


class Segment:
    def __init__(self, text, no_speech_prob=0.0, avg_logprob=-0.2):
        self.text, self.no_speech_prob, self.avg_logprob = text, no_speech_prob, avg_logprob


def test_missing_package_raises_unavailable(monkeypatch, no_model):
    # A None entry in sys.modules makes "import faster_whisper" raise ImportError.
    monkeypatch.setitem(sys.modules, "faster_whisper", None)
    with pytest.raises(transcribe.TranscriptionUnavailable, match="app.install_audio"):
        transcribe.transcribe_bytes(b"data", ".wav")


def test_model_load_failure_raises_unavailable(monkeypatch, no_model):
    class BrokenWhisperModel:
        def __init__(self, *args, **kwargs):
            raise OSError("download failed")

    fake_module = types.ModuleType("faster_whisper")
    fake_module.WhisperModel = BrokenWhisperModel
    monkeypatch.setitem(sys.modules, "faster_whisper", fake_module)
    with pytest.raises(transcribe.TranscriptionUnavailable, match="download failed"):
        transcribe.transcribe_bytes(b"data", ".wav")
    assert transcribe._model is None  # a later request can retry


def test_model_is_loaded_once(monkeypatch, no_model, fake_decode):
    created = []

    class FakeWhisperModel:
        def __init__(self, name, device, compute_type):
            created.append((name, device, compute_type))

        def transcribe(self, audio, **options):
            return [], None

    fake_module = types.ModuleType("faster_whisper")
    fake_module.WhisperModel = FakeWhisperModel
    monkeypatch.setitem(sys.modules, "faster_whisper", fake_module)
    assert transcribe.transcribe_bytes(b"a", ".wav", "en") == ("", "en")
    assert transcribe.transcribe_bytes(b"b", ".wav", "en") == ("", "en")
    assert created == [(transcribe.MODEL_NAME, "cpu", "int8")]


def test_transcribe_joins_segments_and_drops_silence(monkeypatch, fake_decode):
    seen = {}

    class FakeModel:
        def transcribe(self, audio, **options):
            seen["audio"], seen["options"] = audio, options
            return [Segment(" hello "),
                    Segment("unsure but real speech ", avg_logprob=-1.8),        # kept: not silence
                    Segment("Thank you.", no_speech_prob=0.9, avg_logprob=-1.4),  # dropped: silence
                    Segment("world ")], None

    monkeypatch.setattr(transcribe, "_model", FakeModel())
    assert transcribe.transcribe_bytes(b"audio-bytes", ".mp3", "en") == ("hello unsure but real speech world", "en")
    assert seen["audio"] == ("decoded", b"audio-bytes")   # decoded in memory, no temp file
    assert seen["options"]["language"] == "en"
    assert seen["options"]["task"] == "transcribe"
    assert seen["options"]["vad_filter"] is transcribe.vad_available()


def test_language_detection_prefers_english(monkeypatch, fake_decode):
    seen = {}

    class FakeModel:
        def detect_language(self, audio, vad_filter):
            # accented English that Whisper slightly prefers as Malay
            return "ms", 0.55, [("ms", 0.55), ("en", 0.30), ("id", 0.05)]

        def transcribe(self, audio, **options):
            seen.update(options)
            return [Segment("hello")], None

    monkeypatch.setattr(transcribe, "_model", FakeModel())
    assert transcribe.transcribe_bytes(b"x", ".wav") == ("hello", "en")
    assert seen["language"] == "en"


@pytest.mark.parametrize("probs, expected", [
    ([("en", 0.8), ("ms", 0.1)], "en"),
    ([("ms", 0.55), ("en", 0.30)], "en"),             # English wins unless clearly behind
    ([("ms", 0.8), ("id", 0.1), ("en", 0.05)], "ms"),
    ([("id", 0.6), ("en", 0.1)], "ms"),               # Indonesian is treated as Malay
    ([("yue", 0.7), ("en", 0.1)], "zh"),              # Cantonese is treated as Chinese
    ([("ta", 0.85), ("en", 0.05)], "ta"),
    ([("fr", 0.9), ("en", 0.05)], "en"),              # unsupported languages are ignored
    ([], "en"),
])
def test_choose_language(probs, expected):
    assert transcribe.choose_language(probs) == expected
