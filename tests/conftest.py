"""Shared fixtures."""
import os
import tempfile

import pytest

# Tests must not write to the real database or create a salt file in the repo.
# Set these before app.db is imported (it reads them at import time).
_TMP = tempfile.mkdtemp(prefix="scamshield-tests-")
os.environ.setdefault("SCAMSHIELD_DB", "sqlite:///" + os.path.join(_TMP, "test.db").replace(os.sep, "/"))
os.environ.setdefault("SCAMSHIELD_SALT", "test-salt")


@pytest.fixture
def client():
    # Imported here so detector-only test runs don't need FastAPI installed.
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as test_client:   # runs startup, which creates the test database tables
        yield test_client


@pytest.fixture
def fake_transcript(monkeypatch):
    """Replace transcription with a fake.

    Call it with the text to return, or an exception to raise. It returns a list
    of (data, suffix) tuples, one per call, so tests can check what was passed.
    Like the real function, the fake returns (text, language).
    """
    from app import main

    calls = []

    def set_result(result):
        def fake(data, suffix, language=None):
            calls.append((data, suffix))
            if isinstance(result, Exception):
                raise result
            return result, language or "en"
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
