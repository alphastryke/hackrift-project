"""Install the optional speech-to-text packages.

    python -m app.install_audio

Why a script: `faster-whisper` lists `onnxruntime` as a dependency, and onnxruntime has no
build for the newest Python versions (for example 3.15), so `pip install faster-whisper`
fails with a dependency conflict there. onnxruntime is only used for an optional
voice-activity filter, so this installs faster-whisper without it and tries onnxruntime
separately. Everything else (ctranslate2, av, tokenizers...) installs normally.
"""
from __future__ import annotations

import subprocess
import sys

DEPS = ["ctranslate2", "tokenizers", "huggingface-hub", "av", "tqdm", "numpy"]


def pip(*args: str) -> int:
    return subprocess.call([sys.executable, "-m", "pip", "install", *args])


def main() -> int:
    print(f"Python {sys.version.split()[0]}: installing speech-to-text packages...")
    if pip(*DEPS) != 0:
        print("\nCould not install the supporting packages (see the error above).")
        return 1
    if pip("--no-deps", "faster-whisper") != 0:
        print("\nCould not install faster-whisper (see the error above).")
        return 1
    print("\nTrying the optional voice-activity filter (onnxruntime)...")
    if pip("--quiet", "onnxruntime") == 0:
        print("onnxruntime installed: silence is filtered out before transcribing.")
    else:
        print("onnxruntime is not available for this Python version. That is fine: transcription works without it.")
    print("\nDone. Restart the server. The first recording downloads a ~75 MB speech model.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
