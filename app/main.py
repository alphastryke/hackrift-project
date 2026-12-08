from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .engine import analyze_message
from . import transcribe

MAX_AUDIO_BYTES = 25 * 1024 * 1024
AUDIO_SUFFIXES = {".wav", ".mp3", ".m4a", ".mp4", ".ogg", ".oga", ".opus", ".webm", ".flac", ".aac", ".amr", ".3gp"}

STATIC = Path(__file__).resolve().parent.parent / "static"

app = FastAPI(title="Scam Shield", version="0.1.0")


class AnalyzeRequest(BaseModel):
    text: str = Field("", max_length=20000, description="Message or email body")
    sender: str = Field("", max_length=320, description="Phone number, caller ID or email address")
    subject: str = Field("", max_length=500)
    channel: str = Field("message", pattern="^(message|sms|email|call)$")


@app.post("/api/analyze")
def analyze_endpoint(req: AnalyzeRequest):
    return analyze_message(req.text, req.sender, req.subject, req.channel)


@app.post("/api/analyze-audio")
async def analyze_audio(
    file: UploadFile = File(...),
    sender: str = Form("", max_length=320),
    channel: str = Form("call"),
):
    """Transcribe an uploaded recording, then run the normal detector on the transcript."""
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in AUDIO_SUFFIXES:
        raise HTTPException(415, f"Unsupported file type '{suffix}'. Use one of: {', '.join(sorted(AUDIO_SUFFIXES))}")
    data = await file.read(MAX_AUDIO_BYTES + 1)
    if len(data) > MAX_AUDIO_BYTES:
        raise HTTPException(413, "Audio file too large (max 25 MB).")
    if not data:
        raise HTTPException(400, "Empty file.")
    try:
        text = await run_in_threadpool(transcribe.transcribe_bytes, data, suffix)
    except transcribe.TranscriptionUnavailable as e:
        raise HTTPException(503, str(e))
    except Exception:
        raise HTTPException(422, "Could not read this audio file. Try WAV or MP3.")
    if not text:
        raise HTTPException(422, "No speech detected in the recording.")
    if channel not in {"message", "sms", "email", "call"}:
        channel = "call"
    result = analyze_message(text, sender, "", channel)
    result["transcript"] = text
    return result


@app.get("/api/health")
def health():
    return {"status": "ok"}


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
