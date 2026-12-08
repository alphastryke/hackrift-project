"""Speech-to-text for uploaded recordings, using faster-whisper (runs locally).

The model is loaded lazily on first use. Set WHISPER_MODEL to change size
(tiny, base, small, medium). The first call downloads the model (~75 MB for base).
"""
from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path

MODEL_NAME = os.getenv("WHISPER_MODEL", "base")
_model = None
_lock = threading.Lock()


class TranscriptionUnavailable(RuntimeError):
    """faster-whisper is not installed or the model could not be loaded."""


def _get_model():
    global _model
    with _lock:
        if _model is None:
            try:
                from faster_whisper import WhisperModel
            except ImportError as e:
                raise TranscriptionUnavailable(
                    "Recording upload needs the optional speech model. Install it with: pip install -r requirements-audio.txt (requires Python 3.9-3.13). Live listening still works without it."
                ) from e
            try:
                _model = WhisperModel(MODEL_NAME, device="cpu", compute_type="int8")
            except Exception as e:  # download / load failure
                raise TranscriptionUnavailable(f"Could not load Whisper model '{MODEL_NAME}': {e}") from e
    return _model


def transcribe_bytes(data: bytes, suffix: str = ".wav") -> str:
    model = _get_model()
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        tmp.write(data)
        path = Path(tmp.name)
    try:
        segments, _info = model.transcribe(str(path), vad_filter=True)
        return " ".join(s.text.strip() for s in segments).strip()
    finally:
        path.unlink(missing_ok=True)
