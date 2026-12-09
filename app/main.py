import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .detector import analyze
from . import db, i18n
from .samples import SAMPLES, is_sample
from . import transcribe

MAX_AUDIO_BYTES = 25 * 1024 * 1024
AUDIO_SUFFIXES = {".wav", ".mp3", ".m4a", ".mp4", ".ogg", ".oga", ".opus", ".webm", ".flac", ".aac", ".amr", ".3gp"}

STATIC = Path(__file__).resolve().parent.parent / "static"

# Privacy: don't print client IP addresses in the console.
logging.getLogger("uvicorn.access").disabled = True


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
    result = analyze(req.text, req.sender, req.subject, req.channel)
    # Demo messages from the sample buttons are never stored.
    if req.save and (req.text.strip() or req.subject.strip()) and not is_sample(req.text):
        db.save_analysis(result=result, text=req.text, sender=req.sender, subject=req.subject,
                         channel=req.channel, source=req.source)
    return i18n.localize(result, req.lang)


@app.get("/api/samples")
def samples():
    return SAMPLES


async def _read_audio(file: UploadFile) -> tuple[bytes, str]:
    """Validate an upload and return its bytes and extension."""
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in AUDIO_SUFFIXES:
        raise HTTPException(415, f"Unsupported file type '{suffix}'. Use one of: {', '.join(sorted(AUDIO_SUFFIXES))}")
    data = await file.read(MAX_AUDIO_BYTES + 1)
    if len(data) > MAX_AUDIO_BYTES:
        raise HTTPException(413, "Audio file too large (max 25 MB).")
    if not data:
        raise HTTPException(400, "Empty file.")
    return data, suffix


async def _transcribe_upload(data: bytes, suffix: str) -> str:
    try:
        return await run_in_threadpool(transcribe.transcribe_bytes, data, suffix)
    except transcribe.TranscriptionUnavailable as e:
        raise HTTPException(503, str(e))
    except Exception:
        raise HTTPException(422, "Could not read this audio. Try WAV or MP3.")


@app.get("/api/audio-status")
def audio_status():
    """Tells the page whether server-side speech-to-text is installed."""
    return {"available": transcribe.is_available(), "vad": transcribe.vad_available(),
            "hint": None if transcribe.is_available() else transcribe.INSTALL_HINT}


@app.post("/api/transcribe")
async def transcribe_only(file: UploadFile = File(...)):
    """Transcribe a short audio segment (live listening on the server). Nothing is analysed or stored here."""
    data, suffix = await _read_audio(file)
    return {"text": await _transcribe_upload(data, suffix)}


@app.post("/api/analyze-audio")
async def analyze_audio(
    file: UploadFile = File(...),
    sender: str = Form("", max_length=320),
    channel: str = Form("call"),
    lang: str = Form("en"),
):
    """Transcribe an uploaded recording, then run the normal detector on the transcript."""
    data, suffix = await _read_audio(file)
    text = await _transcribe_upload(data, suffix)
    if not text:
        raise HTTPException(422, "No speech detected in the recording.")
    if channel not in {"message", "sms", "email", "call"}:
        channel = "call"
    result = analyze(text, sender, "", channel)
    await run_in_threadpool(lambda: db.save_analysis(
        result=result, text=text, sender=sender, subject="", channel=channel,
        source="audio_upload", audio_type=suffix))
    result = i18n.localize(result, lang)
    result["transcript"] = text
    return result


@app.get("/api/health")
def health():
    return {"status": "ok"}


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})
