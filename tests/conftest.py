"""Shared fixtures."""
import pytest


@pytest.fixture
def client():
    # Imported here so detector-only test runs don't need FastAPI installed.
    from fastapi.testclient import TestClient

    from app.main import app
    return TestClient(app)


@pytest.fixture
def fake_transcript(monkeypatch):
    """Replace transcription with a fake.

    Call it with the text to return, or an exception to raise. It returns a list
    of (data, suffix) tuples, one per call, so tests can check what was passed.
    """
    from app import main

    calls = []

    def set_result(result):
        def fake(data, suffix):
            calls.append((data, suffix))
            if isinstance(result, Exception):
                raise result
            return result
        monkeypatch.setattr(main.transcribe, "transcribe_bytes", fake)
        return calls
    return set_result


@pytest.fixture
def fake_ai(monkeypatch):
    """Install a fake AI backend and select the AI engine.

    Call it with a dict to return, or an exception to raise. It returns a list
    of the argument tuples the backend was called with.
    """
    from app import engine

    calls = []

    def set_result(result):
        def fake(*args):
            calls.append(args)
            if isinstance(result, Exception):
                raise result
            return result
        monkeypatch.setattr(engine, "AI_BACKEND", fake)
        monkeypatch.setenv("SCAM_ENGINE", "ai")
        return calls
    return set_result


@pytest.fixture(autouse=True)
def default_engine(monkeypatch):
    """Tests start on the default rules engine regardless of the caller's environment."""
    monkeypatch.delenv("SCAM_ENGINE", raising=False)
