import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .engine import analyze_message
from . import db, i18n
from .samples import SAMPLES, is_sample
from . import transcribe

MAX_AUDIO_BYTES = 25 * 1024 * 1024
AUDIO_SUFFIXES = {".wav", ".mp3", ".m4a", ".mp4", ".ogg", ".oga", ".opus", ".webm", ".flac", ".aac", ".amr", ".3gp", ".waptt"}


def sniff_audio_suffix(data: bytes) -> str | None:
    """Recognise common audio containers from their first bytes (for files with no or an unusual extension,
    such as a WhatsApp voice note saved without '.opus')."""
    head = data[:16]
    if head[:4] == b"OggS":
        return ".ogg"                       # WhatsApp voice notes: Opus audio in an Ogg container
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return ".wav"
    if head[:4] == b"fLaC":
        return ".flac"
    if head[:5] == b"#!AMR":
        return ".amr"
    if head[4:8] == b"ftyp":
        return ".m4a"                       # MP4 family: m4a, mp4, 3gp
    if head[:4] == b"\x1a\x45\xdf\xa3":
        return ".webm"
    if head[:3] == b"ID3" or (len(head) > 1 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0):
        return ".mp3"
    return None

STATIC = Path(__file__).resolve().parent.parent / "static"

# Privacy: don't print client IP addresses in the console.
logging.getLogger("uvicorn.access").disabled = True
log = logging.getLogger("scamshield.audio")


@asynccontextmanager
async def lifespan(_app):
    db.init_db()
    yield


app = FastAPI(title="Scam Shield", version="0.2.0", lifespan=lifespan)


class AnalyzeRequest(BaseModel):
    text: str = Field("", max_length=20000, description="Message or email body")
    sender: str = Field("", max_length=320, description="Phone number, caller ID or email address")
    subject: str = Field("", max_length=500)
    channel: str = Field("message", pattern="^(message|sms|email|call)$")
    source: str = Field("text_input", pattern="^(text_input|live_listen)$")
    lang: str = Field("en", pattern="^(en|zh|ms|ta)$", description="Language for explanations and advice")
    save: bool = Field(True, description="Store an anonymised copy. Live listening sets this to false while the call is in progress.")


@app.post("/api/analyze")
def analyze_endpoint(req: AnalyzeRequest):
    result = analyze_message(req.text, req.sender, req.subject, req.channel)
    # Demo messages from the sample buttons are never stored.
    if req.save and req.text.strip() and not is_sample(req.text):
        db.save_analysis(result=result, text=req.text, sender=req.sender, subject=req.subject,
                         channel=req.channel, source=req.source)
    return i18n.localize(result, req.lang)


@app.get("/api/samples")
def samples():
    return SAMPLES


async def _read_audio(file: UploadFile) -> tuple[bytes, str]:
    """Validate an upload and return its bytes and extension."""
    suffix = Path(file.filename or "").suffix.lower()
    data = await file.read(MAX_AUDIO_BYTES + 1)
    if len(data) > MAX_AUDIO_BYTES:
        raise HTTPException(413, "Audio file too large (max 25 MB).")
    if not data:
        raise HTTPException(400, "Empty file.")
    if suffix not in AUDIO_SUFFIXES:
        suffix = sniff_audio_suffix(data) or ""
        if not suffix:
            raise HTTPException(415, "Unsupported file type. WhatsApp voice notes (.opus, .ogg) and most audio files "
                                     f"are fine: {', '.join(sorted(AUDIO_SUFFIXES))}")
    return data, suffix


def _clean_language(language: str) -> str | None:
    return language if language in transcribe.ALLOWED_LANGUAGES else None      # None = detect it


async def _transcribe_upload(data: bytes, suffix: str, language: str = "auto") -> tuple[str, str]:
    try:
        return await run_in_threadpool(transcribe.transcribe_bytes, data, suffix, _clean_language(language))
    except transcribe.TranscriptionUnavailable as e:
        raise HTTPException(503, str(e))
    except Exception as e:
        log.exception("Audio transcription failed")      # traceback only, never the message content
        raise HTTPException(422, f"Could not read this audio ({type(e).__name__}: {str(e)[:160]}). "
                                 "If this keeps happening, run: python -m app.check_audio")


@app.get("/api/audio-status")
def audio_status():
    """Tells the page whether server-side speech-to-text is installed."""
    return {"available": transcribe.is_available(), "vad": transcribe.vad_available(),
            "hint": None if transcribe.is_available() else transcribe.INSTALL_HINT}


@app.post("/api/transcribe")
async def transcribe_only(file: UploadFile = File(...), language: str = Form("auto")):
    """Transcribe a short audio segment (live listening on the server). Nothing is analysed or stored here."""
    data, suffix = await _read_audio(file)
    text, lang = await _transcribe_upload(data, suffix, language)
    return {"text": text, "language": lang}


@app.post("/api/analyze-audio")
async def analyze_audio(
    file: UploadFile = File(...),
    sender: str = Form("", max_length=320),
    channel: str = Form("call"),
    lang: str = Form("en"),
    language: str = Form("auto"),
):
    """Transcribe an uploaded recording, then run the normal detector on the transcript."""
    data, suffix = await _read_audio(file)
    text, spoken = await _transcribe_upload(data, suffix, language)
    if not text:
        raise HTTPException(422, "No speech detected in the recording.")
    if channel not in {"message", "sms", "email", "call"}:
        channel = "call"
    result = analyze_message(text, sender, "", channel)
    await run_in_threadpool(lambda: db.save_analysis(
        result=result, text=text, sender=sender, subject="", channel=channel,
        source="audio_upload", audio_type=suffix))
    result = i18n.localize(result, lang)
    result["transcript"] = text
    result["language"] = spoken
    return result


@app.get("/api/health")
def health():
    return {"status": "ok"}


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})
