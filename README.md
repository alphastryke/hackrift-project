# Scam Shield (hackathon prototype)

Paste an SMS, chat message, email or call transcript, plus the sender (phone number, caller ID or email address). The app returns a 0-100 risk score, a label (`low_risk`, `suspicious`, `likely_scam`), the red flags it found, and advice.

## Run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open http://localhost:8000.

**Optional, for uploading recordings:** `pip install -r requirements-audio.txt`. This needs Python 3.9-3.13. On newer Python versions (for example 3.15) the speech package `onnxruntime` can't be installed, so create the venv with an older Python (`py -3.12 -m venv .venv` on Windows). The rest of the app, including live listening, works without it. The first audio upload downloads a small Whisper speech model (about 75 MB for the default `base`; set `WHISPER_MODEL=tiny` for faster, less accurate transcription). API docs are at http://localhost:8000/docs.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests don't need the speech model; transcription is faked in `tests/test_api.py`. GitHub Actions runs the same suite on Python 3.10-3.13 for every pull request and every push to `main` (`.github/workflows/ci.yml`).

| File | Covers |
|---|---|
| `tests/test_detector.py` | scoring, labels, text rules, URL/phone extraction, advice, and scam/legitimate message samples |
| `tests/test_checks.py` | URL, phone number and email sender checks |
| `tests/test_api.py` | the HTTP endpoints, including upload limits and error codes |
| `tests/test_transcribe.py` | transcription wiring, without loading Whisper |
| `tests/test_performance.py` | time limits for `analyze()` on inputs up to the 20,000-character API maximum |

CI also prints a coverage report. To get it locally, run `pytest --cov=app --cov-report=term-missing`.

### Known limitations

Detection mistakes we know about are kept as tests marked `xfail` in `tests/test_detector.py` and `tests/test_checks.py`. They run on every build. `xfail_strict` is on, so when a fix makes one pass, the suite fails until the marker is removed.

- **False positives:** brand names found inside unrelated words (`groups.google.com` matches "ups", `pineapple.com` matches "apple"). Single keywords like "password", "bitcoin", "congratulations", "government" or "CEO" score as suspicious even when nothing is being requested.
- **Misses:** each rule counts only its first match, and some wordings aren't covered (for example "account is locked").
- **Slow inputs:** `URL_RE` and `EMAIL_RE` backtrack quadratically on long runs of letters, digits, dots or hyphens. A 20,000-character input such as `a.a.a.…` takes about 10 seconds, and each request like that holds a server thread, so a few of them can stall the app.

## API

`POST /api/analyze`

```json
{"text": "...", "sender": "+1 876 555 0142", "subject": "", "channel": "sms"}
```

`channel` is one of `message`, `sms`, `email`, `call`. Response: `score`, `label`, `flags[]` (`category`, `weight`, `reason`, `evidence`), `urls`, `phones`, `advice`, `engine`.

### Engines

`engine` says which scorer produced the result. `SCAM_ENGINE=rules` (default) uses the static rules. `SCAM_ENGINE=ai` asks an AI backend for the score and keeps the rules' flags as evidence; the response then also has `rules_score` and, when the backend supplies one, `summary`. If the AI is not configured, times out, errors or returns an invalid score, the rules answer and the response has `engine: "rules"` plus `fallback_reason` (`ai_not_configured`, `ai_error`, `ai_invalid_response` or `unknown_engine_setting`). No real AI backend exists yet; see `app/engine.py`.

## Voice features

- **Listen to call:** click the button, allow the microphone, and put the phone call on speakerphone. The browser transcribes speech live and the score refreshes every 3 seconds. Needs Chrome or Edge; Chrome sends the audio to Google for recognition. A web app can't tap call audio directly, because iOS and Android block that.
- **Upload recording:** upload WAV, MP3, M4A, OGG, FLAC, AMR and similar files (25 MB max). The server transcribes them locally with faster-whisper and runs the same detector. `POST /api/analyze-audio` (multipart: `file`, optional `sender`).

## What it checks (`app/detector.py`)

| Area | Examples |
|---|---|
| Message text | urgency, threats, requests for passwords/OTP/PIN, gift card/crypto payments, prizes, secrecy, delivery fees, fake job/investment offers |
| Links | raw IPs, URL shorteners, punycode, `@` tricks, high-abuse TLDs, brand lookalikes (`paypa1.com`, `chase-secure-login.xyz`) |
| Caller ID / phone | hidden or unknown, short codes, "one-ring" callback prefixes, fake-looking numbers |
| Email sender | brand named in display name or body but sent from a free or unrelated domain, lookalike sender domains |

Scores combine as `1 - prod(1 - weight)`, so several weak signals add up and one strong signal already scores high. Weights and patterns are at the top of `detector.py`.

## Ideas for next steps

- Add an LLM second opinion behind an optional API key.
- Real call screening through Twilio (forward suspicious calls to a number you own).
- Train a classifier on the SMS Spam Collection and blend it with the rules.
- Check links against Google Safe Browsing or PhishTank, and domain age via WHOIS.
- Look up phone numbers in a reported-numbers database.
- Build a browser extension or a share-sheet target for phones.
