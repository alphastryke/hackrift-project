# Scam Shield (hackathon prototype)

Paste an SMS, chat message, email or call transcript, plus the sender (phone number, caller ID or email address). The app returns a 0-100 risk score, a label (`low_risk`, `suspicious`, `likely_scam`, or `spam` for promotional messages that don't look like scams, or `harmful` for offers to sell illegal or banned goods), the red flags it found, and advice.

## Run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --no-access-log
```

Open http://localhost:8000.

**Optional, for uploading recordings:** `pip install -r requirements-audio.txt`. This needs Python 3.9-3.13. On newer Python versions (for example 3.15) the speech package `onnxruntime` can't be installed, so create the venv with an older Python (`py -3.12 -m venv .venv` on Windows). The rest of the app, including live listening, works without it. The first audio upload downloads a small Whisper speech model (about 75 MB for the default `base`; set `WHISPER_MODEL=tiny` for faster, less accurate transcription). API docs are at http://localhost:8000/docs.

## API

`POST /api/analyze`

```json
{"text": "...", "sender": "+1 876 555 0142", "subject": "", "channel": "sms"}
```

`channel` is one of `message`, `sms`, `email`, `call`. Response: `score`, `label`, `flags[]` (`category`, `weight`, `reason`, `evidence`), `urls`, `phones`, `advice`.

## Voice features

- **Listen to call:** click the button, allow the microphone, and put the phone call on speakerphone. The browser transcribes speech live and the score refreshes every 3 seconds. Needs Chrome or Edge; Chrome sends the audio to Google for recognition. A web app can't tap call audio directly, because iOS and Android block that.
- **Upload recording:** upload WAV, MP3, M4A, OGG, FLAC, AMR and similar files (25 MB max). The server transcribes them locally with faster-whisper and runs the same detector. `POST /api/analyze-audio` (multipart: `file`, optional `sender`).

## Data storage (anonymous, write-only)

Every analysis is saved to a local SQLite file, `scamshield.db`, created automatically on first start (git-ignored). Set `SCAMSHIELD_DB` to use another database such as Postgres.

| Table | Contents |
|---|---|
| `conversations` | topics, time (rounded to the hour), channel, source (`text_input`, `live_listen`, `audio_upload`), hashed sender, masked subject and content, audio file type, score, label, `scam_type`, detector version |
| `flags` | one row per red flag: category, weight, reason, masked evidence |
| `indicators` | phone/email hashes and link domains with `times_seen` and `times_flagged` |
| `conversation_indicators` | links conversations to indicators |

Privacy measures (`app/privacy.py`):
- No accounts, IP addresses, device IDs or session IDs are stored.
- Phone numbers, emails, long digit strings (OTPs, card numbers) and URL paths/queries are masked before saving. Names in greetings and sign-offs are masked on a best-effort basis.
- Senders are stored as a salted hash (`SCAMSHIELD_SALT`, or an auto-generated `.scamshield_salt` file). Hidden caller IDs are stored as `hidden`.
- Audio is never stored. Live listening saves once when you stop, not on every refresh.
- No API endpoint reads stored data back.
- Masking is pattern-based and will miss some details, so the UI asks users not to paste personal information.

## What it checks (`app/detector.py`)

| Area | Examples |
|---|---|
| Message text | urgency, threats, requests for passwords/OTP/PIN, gift card/crypto payments, prizes, secrecy, delivery fees, fake job/investment offers |
| Links | raw IPs, URL shorteners, punycode, `@` tricks, high-abuse TLDs, brand lookalikes (`paypa1.com`, `chase-secure-login.xyz`) |
| Caller ID / phone | hidden or unknown, short codes, "one-ring" callback prefixes, fake-looking numbers |
| Risky topics (content warnings) | gambling/betting, loans and lending, illegal activity, adult content and sextortion, age-restricted products (vaping, tobacco, alcohol, cannabis), self-harm |
| Promotion and obfuscation | marketing wording ("special offer", "low rates", "apply now"); two or more hits without strong scam signals gives the `spam` label. Digits swapped for letters ("L0CAL") are flagged separately |
| Email sender | brand named in display name or body but sent from a free or unrelated domain, lookalike sender domains |

The detector is tuned for a **Singapore context** (for example, vapes are banned and licensed moneylenders may not solicit loans by SMS). Risky topics are always shown as content warnings. A plain mention scores low (for example "my cousin got fined for vaping" scores 25), while sale or promotional wording on top of the topic scores much higher (a vape ad scores 78 and is labelled `harmful`). Offers of crime services such as money mule recruitment or stolen cards score high on their own. Self-harm shows a support message with crisis lines, never raises the score, and its text is not stored. Weights are in `TOPIC_RULES`; promo and sale wording is in `PROMO_RULES` and `SALE_INTENT`.

Scores combine as `1 - prod(1 - weight)`, so several weak signals add up and one strong signal already scores high. Weights and patterns are at the top of `detector.py`.

## Ideas for next steps

- Add an LLM second opinion behind an optional API key.
- Real call screening through Twilio (forward suspicious calls to a number you own).
- Train a classifier on the SMS Spam Collection and blend it with the rules.
- Check links against Google Safe Browsing or PhishTank, and domain age via WHOIS.
- Look up phone numbers in a reported-numbers database.
- Build a browser extension or a share-sheet target for phones.
