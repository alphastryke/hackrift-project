from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .detector import analyze

STATIC = Path(__file__).resolve().parent.parent / "static"

app = FastAPI(title="Scam Shield", version="0.1.0")


class AnalyzeRequest(BaseModel):
    text: str = Field("", max_length=20000, description="Message or email body")
    sender: str = Field("", max_length=320, description="Phone number, caller ID or email address")
    subject: str = Field("", max_length=500)
    channel: str = Field("message", pattern="^(message|sms|email|call)$")


@app.post("/api/analyze")
def analyze_endpoint(req: AnalyzeRequest):
    return analyze(req.text, req.sender, req.subject, req.channel)


@app.get("/api/health")
def health():
    return {"status": "ok"}


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
