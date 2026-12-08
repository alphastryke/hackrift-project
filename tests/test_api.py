"""HTTP tests for app/main.py using FastAPI's TestClient.

Transcription is replaced with a fake so these tests don't need faster-whisper.
"""
import pytest
from fastapi.testclient import TestClient

from app import main

client = TestClient(main.app)


@pytest.fixture
def fake_transcript(monkeypatch):
    """Make transcribe_bytes return the given text (or raise the given exception)."""
    def set_result(result):
        def fake(data, suffix):
            if isinstance(result, Exception):
                raise result
            return result
        monkeypatch.setattr(main.transcribe, "transcribe_bytes", fake)
    return set_result


def upload(name="call.wav", data=b"RIFFfake", **form):
    return client.post("/api/analyze-audio", files={"file": (name, data, "audio/wav")}, data=form)


# ---------------------------------------------------------------------------
# Basic routes
# ---------------------------------------------------------------------------

def test_health():
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_index_serves_ui():
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "Scam Shield" in r.text


def test_static_mount():
    r = client.get("/static/index.html")
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# POST /api/analyze
# ---------------------------------------------------------------------------

def test_analyze_scam():
    r = client.post("/api/analyze", json={
        "text": "This is the IRS. Pay with gift cards or a warrant will be issued.",
        "channel": "call",
    })
    assert r.status_code == 200
    body = r.json()
    assert body["label"] == "likely_scam"
    assert {"score", "label", "flags", "urls", "phones", "advice"} <= set(body)


def test_analyze_defaults():
    r = client.post("/api/analyze", json={})
    assert r.status_code == 200
    assert r.json()["score"] == 0


@pytest.mark.parametrize("payload", [
    {"text": "hi", "channel": "fax"},
    {"text": "x" * 20001},
    {"text": "hi", "sender": "x" * 321},
    {"text": "hi", "subject": "x" * 501},
])
def test_analyze_validation(payload):
    assert client.post("/api/analyze", json=payload).status_code == 422


# ---------------------------------------------------------------------------
# POST /api/analyze-audio
# ---------------------------------------------------------------------------

def test_audio_success(fake_transcript):
    fake_transcript("This is the IRS. Pay with gift cards. Do not hang up.")
    r = upload(sender="Unknown")
    assert r.status_code == 200
    body = r.json()
    assert body["transcript"] == "This is the IRS. Pay with gift cards. Do not hang up."
    assert body["label"] == "likely_scam"


def test_audio_unsupported_type():
    r = upload(name="notes.txt")
    assert r.status_code == 415
    assert ".wav" in r.json()["detail"]


def test_audio_suffix_is_case_insensitive(fake_transcript):
    fake_transcript("hello")
    assert upload(name="CALL.WAV").status_code == 200


def test_audio_too_large(monkeypatch):
    monkeypatch.setattr(main, "MAX_AUDIO_BYTES", 10)
    r = upload(data=b"x" * 11)
    assert r.status_code == 413


def test_audio_empty():
    r = upload(data=b"")
    assert r.status_code == 400


def test_audio_transcription_unavailable(fake_transcript):
    fake_transcript(main.transcribe.TranscriptionUnavailable("speech model not installed"))
    r = upload()
    assert r.status_code == 503
    assert r.json()["detail"] == "speech model not installed"


def test_audio_unreadable(fake_transcript):
    fake_transcript(ValueError("bad codec"))
    r = upload()
    assert r.status_code == 422
    assert "Could not read" in r.json()["detail"]


def test_audio_no_speech(fake_transcript):
    fake_transcript("")
    r = upload()
    assert r.status_code == 422
    assert "No speech" in r.json()["detail"]


def test_audio_invalid_channel_falls_back_to_call(fake_transcript):
    fake_transcript("hello")
    # With no sender, the "call" channel adds a missing caller ID flag.
    flags = upload(channel="fax").json()["flags"]
    assert any(f["category"] == "caller_id" for f in flags)


def test_audio_email_channel_has_no_caller_id_flag(fake_transcript):
    fake_transcript("hello")
    flags = upload(channel="email").json()["flags"]
    assert not any(f["category"] == "caller_id" for f in flags)
