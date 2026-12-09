"""HTTP tests for app/main.py using FastAPI's TestClient.

Transcription is replaced with a fake (see conftest.py), so these tests don't
need faster-whisper.
"""
import pytest

from app import main
from app.detector import analyze


def upload(client, name="call.wav", data=b"RIFFfake", **form):
    return client.post("/api/analyze-audio", files={"file": (name, data, "audio/wav")}, data=form)


# ---------------------------------------------------------------------------
# Basic routes
# ---------------------------------------------------------------------------

def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_index_serves_ui(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "SureOrNot" in r.text


def test_static_mount(client):
    assert client.get("/static/index.html").status_code == 200


def test_unknown_static_file_is_404(client):
    assert client.get("/static/missing.js").status_code == 404


def test_openapi_lists_endpoints(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert {"/api/analyze", "/api/analyze-audio", "/api/health"} <= set(paths)


@pytest.mark.parametrize("method, path", [
    ("get", "/api/analyze"),
    ("get", "/api/analyze-audio"),
    ("post", "/api/health"),
])
def test_wrong_method(client, method, path):
    assert getattr(client, method)(path).status_code == 405


# ---------------------------------------------------------------------------
# POST /api/analyze
# ---------------------------------------------------------------------------

def test_analyze_scam(client):
    r = client.post("/api/analyze", json={
        "text": "This is the IRS. Pay with gift cards or a warrant will be issued.",
        "channel": "call",
    })
    assert r.status_code == 200
    body = r.json()
    assert body["label"] == "likely_scam"
    assert set(body) == {"score", "label", "tier", "flags", "urls", "phones", "warnings", "topics",
                         "promo_hits", "advice_ids", "advice", "engine"}


@pytest.mark.parametrize("payload", [
    {"text": "Verify your account at paypa1.com", "sender": "+1 809 555 0101", "channel": "sms"},
    {"text": "Dear customer, see attached", "sender": "PayPal <x@gmail.com>", "subject": "Final notice", "channel": "email"},
    {"text": "Hi, lunch tomorrow?"},
])
def test_analyze_returns_detector_output(client, payload):
    expected = analyze(payload.get("text", ""), payload.get("sender", ""),
                       payload.get("subject", ""), payload.get("channel", "message"))
    assert client.post("/api/analyze", json=payload).json() == {**expected, "engine": "rules"}


def test_analyze_defaults(client):
    r = client.post("/api/analyze", json={})
    assert r.status_code == 200
    assert r.json()["score"] == 0


@pytest.mark.parametrize("channel", ["message", "sms", "email", "call"])
def test_analyze_accepts_each_channel(client, channel):
    assert client.post("/api/analyze", json={"text": "hi", "channel": channel}).status_code == 200


def test_analyze_accepts_max_lengths(client):
    # Spaces keep this fast; see test_performance.py for slow inputs.
    r = client.post("/api/analyze", json={"text": ("hi " * 6667)[:20000], "sender": "x" * 320, "subject": "x" * 500})
    assert r.status_code == 200


@pytest.mark.parametrize("payload", [
    {"text": "hi", "channel": "fax"},
    {"text": "hi", "channel": "SMS"},
    {"text": "x" * 20001},
    {"text": "hi", "sender": "x" * 321},
    {"text": "hi", "subject": "x" * 501},
    {"text": 123},
    {"text": ["a", "b"]},
    {"text": None},
])
def test_analyze_validation(client, payload):
    assert client.post("/api/analyze", json=payload).status_code == 422


def test_analyze_rejects_non_json(client):
    r = client.post("/api/analyze", content=b"not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# POST /api/analyze-audio
# ---------------------------------------------------------------------------

def test_audio_success(client, fake_transcript):
    calls = fake_transcript("This is the IRS. Pay with gift cards. Do not hang up.")
    r = upload(client, data=b"RIFF1234", sender="Unknown")
    assert r.status_code == 200
    body = r.json()
    assert body["transcript"] == "This is the IRS. Pay with gift cards. Do not hang up."
    assert body["label"] == "likely_scam"
    assert calls == [(b"RIFF1234", ".wav")]


def test_audio_result_matches_detector(client, fake_transcript):
    text = "Your account will be suspended. Call 1-800-555-0199 now."
    fake_transcript(text)
    body = upload(client, sender="+1 809 555 0101").json()
    assert body.pop("transcript") == text
    assert body.pop("language") == "en"
    assert body == {**analyze(text, "+1 809 555 0101", "", "call"), "engine": "rules"}


@pytest.mark.parametrize("suffix", sorted(main.AUDIO_SUFFIXES))
def test_audio_accepts_each_supported_suffix(client, fake_transcript, suffix):
    calls = fake_transcript("hello")
    assert upload(client, name=f"call{suffix}").status_code == 200
    assert calls[0][1] == suffix


def test_audio_suffix_is_case_insensitive(client, fake_transcript):
    calls = fake_transcript("hello")
    assert upload(client, name="CALL.WAV").status_code == 200
    assert calls[0][1] == ".wav"


@pytest.mark.parametrize("name", ["notes.txt", "call", "call.wav.exe", ".wav"])
def test_audio_unsupported_type(client, fake_transcript, name):
    calls = fake_transcript("hello")
    r = upload(client, name=name)
    assert r.status_code == 415
    assert ".wav" in r.json()["detail"]
    assert calls == []  # rejected before transcription


def test_audio_size_limit(client, fake_transcript, monkeypatch):
    calls = fake_transcript("hello")
    monkeypatch.setattr(main, "MAX_AUDIO_BYTES", 10)
    assert upload(client, data=b"x" * 10).status_code == 200
    r = upload(client, data=b"x" * 11)
    assert r.status_code == 413
    assert len(calls) == 1  # the oversized file never reached transcription


def test_audio_empty(client):
    assert upload(client, data=b"").status_code == 400


def test_audio_missing_file(client):
    assert client.post("/api/analyze-audio", data={"sender": "x"}).status_code == 422


def test_audio_sender_too_long(client, fake_transcript):
    fake_transcript("hello")
    assert upload(client, sender="x" * 321).status_code == 422


def test_audio_transcription_unavailable(client, fake_transcript):
    fake_transcript(main.transcribe.TranscriptionUnavailable("speech model not installed"))
    r = upload(client)
    assert r.status_code == 503
    assert r.json()["detail"] == "speech model not installed"


def test_audio_unreadable(client, fake_transcript):
    fake_transcript(ValueError("bad codec"))
    r = upload(client)
    assert r.status_code == 422
    assert "Could not read" in r.json()["detail"]


def test_audio_no_speech(client, fake_transcript):
    fake_transcript("")
    r = upload(client)
    assert r.status_code == 422
    assert "No speech" in r.json()["detail"]


@pytest.fixture
def saved(monkeypatch):
    """Capture what the endpoints store instead of writing to the database."""
    rows = []
    monkeypatch.setattr(main.db, "save_analysis", lambda **kwargs: rows.append(kwargs))
    return rows


def test_audio_invalid_channel_falls_back_to_call(client, fake_transcript, saved):
    fake_transcript("hello")
    assert upload(client, channel="fax").status_code == 200
    assert saved[0]["channel"] == "call"
    assert saved[0]["source"] == "audio_upload"


def test_audio_email_channel_is_kept(client, fake_transcript, saved):
    fake_transcript("hello")
    assert upload(client, channel="email").status_code == 200
    assert saved[0]["channel"] == "email"


def test_missing_sender_adds_no_flag_for_calls(client, fake_transcript):
    # The sender field is optional, so leaving it empty is not a red flag.
    fake_transcript("hello")
    assert upload(client).json()["flags"] == []


def test_analyze_does_not_store_empty_or_sample_messages(client, saved):
    from app.samples import SAMPLES
    client.post("/api/analyze", json={"text": "   ", "subject": "Only a subject"})
    client.post("/api/analyze", json={"text": SAMPLES[0]["text"]})
    client.post("/api/analyze", json={"text": "a real message about lunch", "save": False})
    assert saved == []
    client.post("/api/analyze", json={"text": "a real message about lunch"})
    assert [row["text"] for row in saved] == ["a real message about lunch"]


# ---------------------------------------------------------------------------
# Engine selection through the API
# ---------------------------------------------------------------------------

def test_analyze_uses_ai_engine_when_selected(client, fake_ai):
    fake_ai({"score": 88, "summary": "Phishing."})
    body = client.post("/api/analyze", json={"text": "hi"}).json()
    assert (body["engine"], body["score"], body["summary"]) == ("ai", 88, "Phishing.")


def test_analyze_falls_back_when_ai_fails(client, fake_ai):
    fake_ai(TimeoutError())
    r = client.post("/api/analyze", json={"text": "Pay with gift cards, urgent"})
    assert r.status_code == 200
    assert (r.json()["engine"], r.json()["fallback_reason"]) == ("rules", "ai_error")


def test_audio_uses_ai_engine_when_selected(client, fake_transcript, fake_ai):
    fake_transcript("hello there")
    fake_ai({"score": 70})
    body = upload(client).json()
    assert (body["engine"], body["score"], body["transcript"]) == ("ai", 70, "hello there")


def test_ai_result_is_stored_with_ai_score(client, fake_ai, saved):
    fake_ai({"score": 90})
    client.post("/api/analyze", json={"text": "a real message about lunch"})
    assert (saved[0]["result"]["engine"], saved[0]["result"]["score"]) == ("ai", 90)


def test_samples_endpoint_lists_the_demo_buttons(client):
    ids = [s["id"] for s in client.get("/api/samples").json()]
    assert ids == ["bank_sms", "phishing_email", "delivery_fee", "prize_call", "legit", "promo_spam", "vape_ad", "fake_goods",
                   "moneylender_ad", "job_scam", "casino_ad", "gov_payout", "wrong_number", "call_locked"]
    labels = open("static/index.html", encoding="utf-8").read()
    assert all(f'"s_{i}"' in labels for i in ids)   # every button has a label


def test_ui_fields_adapt_to_the_channel(client):
    """SMS: sender and message only. Email: subject, email-address sender. Call: caller ID and transcript tools."""
    import re
    html = client.get("/").text
    fields = dict(re.findall(r"^\s+(sms|email|call|message):\s+(\{[^}]*\})", html, re.M))
    assert fields["sms"].replace(" ", "") == "{subject:false,audio:false}"
    assert fields["email"].replace(" ", "") == "{subject:true,audio:true}"
    assert fields["call"].replace(" ", "") == "{subject:false,audio:true}"
    assert fields["message"].replace(" ", "") == "{subject:true,audio:true}"
    assert '"sender_ph_email": "security@paypa1-alerts.com"' in html   # no phone-number hint for email


def test_ui_phone_fields_accept_numbers_only(client):
    """SMS and call senders are phone-only; a hidden caller is a checkbox that still sends "unknown"."""
    html = client.get("/").text
    assert "function phoneOnly() { return ['sms', 'call'].includes" in html
    assert 'id="hiddenSender"' in html
    assert "return 'unknown';" in html
    flags = analyze("Your account will be suspended", "unknown", channel="call")["flags"]
    assert "caller_id" in {f["category"] for f in flags}


def test_ui_has_clear_button(client):
    html = client.get("/").text
    assert 'id="clear"' in html and "$('clear').onclick = clearAll;" in html
    body = html[html.index("function clearAll()"):html.index("$('clear').onclick")]
    for field in ("text", "subject", "sender"):
        assert f"$('{field}').value = ''" in body


def test_promo_sample_is_labelled_spam(client):
    sample = next(s for s in client.get("/api/samples").json() if s["id"] == "promo_spam")
    body = client.post("/api/analyze", json={k: sample[k] for k in ("text", "sender", "subject", "channel")}).json()
    assert body["label"] == "spam" and body["tier"] == "low_risk"


def test_ui_hides_server_speech_controls_when_unavailable(client):
    html = client.get("/").text
    assert "[hidden] { display:none !important; }" in html   # hidden must beat label.check's display:flex
    start = html.index("getAudioInfo().then(info => {")
    assert "$('uploadBtn').hidden = true; $('serverModeField').hidden = true;" in html[start:start + 300]


def test_render_blueprint_runs_the_app():
    text = open("render.yaml", encoding="utf-8").read()
    assert "plan: free" in text and "runtime: python" in text
    assert "startCommand: uvicorn app.main:app" in text and "$PORT" in text
    assert "healthCheckPath: /api/health" in text and "SUREORNOT_SALT" in text
