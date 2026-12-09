"""Diagnose speech-to-text problems.

    python -m app.check_audio                 # check the installed packages
    python -m app.check_audio voice-note.opus # also try to decode (and transcribe) a file
"""
from __future__ import annotations

import importlib
import sys


def version(mod: str) -> str:
    try:
        m = importlib.import_module(mod)
        return getattr(m, "__version__", None) or "installed"
    except Exception as e:  # noqa: BLE001
        return f"MISSING ({type(e).__name__}: {str(e)[:60]})"


def main(argv: list[str]) -> int:
    print(f"Python {sys.version.split()[0]}")
    for mod in ("av", "faster_whisper", "ctranslate2", "numpy", "tokenizers", "huggingface_hub", "onnxruntime"):
        note = "  (optional: silence filter)" if mod == "onnxruntime" else ""
        print(f"  {mod:<16} {version(mod)}{note}")
    if not argv:
        print("\nTo test a file:  python -m app.check_audio path\\to\\voice-note.opus")
        return 0
    from . import transcribe
    data = open(argv[0], "rb").read()
    print(f"\nFile: {argv[0]} ({len(data)} bytes, starts with {data[:4]!r})")
    try:
        audio = transcribe.decode_audio(data)
        print(f"Decoding OK: {len(audio) / 16000:.1f} seconds of audio")
    except Exception as e:  # noqa: BLE001
        print(f"Decoding FAILED: {type(e).__name__}: {e}")
        return 1
    try:
        print("Transcribing (the first run downloads the model)...")
        text, lang = transcribe.transcribe_bytes(data)
        print(f"Language used: {lang}\nText:", text or "(no speech found)")
    except Exception as e:  # noqa: BLE001
        print(f"Transcription FAILED: {type(e).__name__}: {e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
