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
