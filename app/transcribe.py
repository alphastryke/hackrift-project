"""Speech-to-text for uploaded recordings and live listening, using faster-whisper (runs on this machine).

The model is loaded lazily on first use. Set WHISPER_MODEL to change size
(tiny, base, small, medium). The first call downloads the model (~75 MB for base).

Install with:  python -m app.install_audio
"""
from __future__ import annotations

import importlib.util
import io
import os
import threading

MODEL_NAME = os.getenv("WHISPER_MODEL", "base")
INSTALL_HINT = "Install the speech model with: python -m app.install_audio"
_model = None
_lock = threading.Lock()


class TranscriptionUnavailable(RuntimeError):
    """faster-whisper is not installed or the model could not be loaded."""


def is_available() -> bool:
    """True when the speech packages are installed (the model itself downloads on first use)."""
    return all(importlib.util.find_spec(m) is not None for m in ("faster_whisper", "ctranslate2", "av"))


def vad_available() -> bool:
    """The voice-activity filter needs onnxruntime, which has no build for some Python versions."""
    return importlib.util.find_spec("onnxruntime") is not None


def _get_model():
    global _model
    with _lock:
        if _model is None:
            try:
                from faster_whisper import WhisperModel
            except ImportError as e:
                raise TranscriptionUnavailable(f"Speech-to-text is not installed. {INSTALL_HINT}") from e
            try:
                _model = WhisperModel(MODEL_NAME, device="cpu", compute_type="int8")
            except Exception as e:  # download / load failure
                raise TranscriptionUnavailable(f"Could not load Whisper model '{MODEL_NAME}': {e}") from e
    return _model


# Whisper picks from ~99 languages. Short or accented English is often mistaken for Malay or Indonesian,
# and the "transcript" then comes out as Malay. So detection is limited to the languages this app supports,
# and English wins unless another language is clearly ahead.
ALLOWED_LANGUAGES = ("en", "zh", "ms", "ta")
LANGUAGE_ALIASES = {"id": "ms", "jw": "ms", "su": "ms", "yue": "zh"}   # Indonesian/Javanese/Sundanese ~ Malay, Cantonese ~ Chinese
ENGLISH_BIAS = 2.5          # another language must score 2.5x English to override it


def choose_language(probs: list[tuple[str, float]]) -> str:
    """Pick the spoken language from Whisper's per-language probabilities."""
    scores: dict[str, float] = {}
    for lang, p in probs:
        lang = LANGUAGE_ALIASES.get(lang, lang)
        if lang in ALLOWED_LANGUAGES:
            scores[lang] = scores.get(lang, 0.0) + float(p)
    if not scores:
        return "en"
    best = max(scores, key=scores.get)
    if best != "en" and scores.get("en", 0.0) * ENGLISH_BIAS >= scores[best]:
        return "en"
    return best


def _as_list(x) -> list:
    return list(x) if isinstance(x, (list, tuple)) else ([] if x is None else [x])


def decode_audio(data: bytes):
    """Decode any audio PyAV/FFmpeg can read (WhatsApp .opus/.ogg, m4a, mp3, wav, webm...) to 16 kHz mono float32.

    faster-whisper's own decode_audio breaks with the newest PyAV (av 19 removed an argument it passes),
    so this uses only the stable parts of the PyAV API and reads from memory (no temp file to lock on Windows).
    """
    import av
    import numpy as np

    chunks = []
    with av.open(io.BytesIO(data)) as container:
        if not container.streams.audio:
            raise ValueError("this file has no audio track")
        resampler = av.AudioResampler(format="s16", layout="mono", rate=16000)
        for frame in container.decode(audio=0):
            chunks.extend(out.to_ndarray().reshape(-1) for out in _as_list(resampler.resample(frame)))
        chunks.extend(out.to_ndarray().reshape(-1) for out in _as_list(resampler.resample(None)))   # flush
    if not chunks:
        raise ValueError("no audio could be decoded from this file")
    return np.concatenate(chunks).astype(np.float32) / 32768.0


def transcribe_bytes(data: bytes, suffix: str = ".wav", language: str | None = None) -> tuple[str, str]:
    """Transcribe audio. `language` is en / zh / ms / ta, or None / "auto" to detect it. Returns (text, language)."""
    model = _get_model()
    audio = decode_audio(data)
    lang = language if language in ALLOWED_LANGUAGES else None
    if lang is None:
        try:
            _lang, _p, probs = model.detect_language(audio, vad_filter=False)
        except Exception:        # e.g. an English-only model
            probs = []
        lang = choose_language(probs)
    extra = {"initial_prompt": "以下是普通话的句子。"} if lang == "zh" else {}   # nudges Whisper to write Simplified Chinese
    segments, _info = model.transcribe(audio, language=lang, task="transcribe", vad_filter=vad_available(), **extra)
    # Whisper invents text ("Thank you.") on silence; drop segments it is unsure contain speech.
    # Drop a segment only when Whisper thinks it is silence AND is unsure of the words (its own default rule).
    # Dropping every low-confidence segment threw away real speech, such as links and phone numbers.
    kept = [s.text.strip() for s in segments
            if not (getattr(s, "no_speech_prob", 0) > 0.6 and getattr(s, "avg_logprob", 0) < -1.0)]
    return " ".join(kept).strip(), lang
