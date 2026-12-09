---
title: SureOrNot
emoji: 🛡
colorFrom: red
colorTo: yellow
sdk: docker
app_port: 7860
pinned: false
---

# SureOrNot (hackathon prototype)

Paste an SMS, chat message, email or call transcript, plus the sender (phone number, caller ID or email address). The app returns a 0-100 risk score, a label (`low_risk`, `suspicious`, `likely_scam`, or `spam` for promotional messages that don't look like scams, or `harmful` for offers to sell illegal or banned goods), the red flags it found, and advice.

## Run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --no-access-log
```

Open http://localhost:8000.

**Optional, for recordings and private listening:** run `python -m app.install_audio` (works on every Python version, including 3.15). Do not run `pip install faster-whisper` directly on very new Python versions: it needs `onnxruntime`, which has no build there, and pip stops with a dependency conflict. The installer skips that package (it only powers an optional silence filter). The rest of the app works without this step.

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

- **False positives:** none are tracked as `xfail` right now. A brand at the start of an unrelated domain is still flagged (`apple-farm.com`, `chasebank.com`); whether it should be is an open decision. "Send the code" is read as a request for a one-time code even in a non-scam context, such as source code.
- **Misses:** each rule counts only its first match, so a prize message that repeats its lure is under-scored (`prize_undercounted` in `tests/test_detector.py`), and wordings the keyword rules don't cover are missed.

## API

`POST /api/analyze`

```json
{"text": "...", "sender": "+1 876 555 0142", "subject": "", "channel": "sms"}
```

`channel` is one of `message`, `sms`, `email`, `call`. Response: `score`, `label`, `flags[]` (`category`, `weight`, `reason`, `evidence`), `urls`, `phones`, `advice`, `engine`.

### Engines

`engine` says which scorer produced the result. `SCAM_ENGINE=rules` (default) uses the static rules. `SCAM_ENGINE=ai` asks an AI backend for the score and keeps the rules' flags as evidence; `tier` and `label` follow the AI score with the same thresholds, except that the rules' content labels `spam` and `harmful` are kept. The response then also has `rules_score` and, when the backend supplies one, `summary`, and stored rows get `detector_version` `ai+rules-…`. If the AI is not configured, times out, errors or returns an invalid score, the rules answer and the response has `engine: "rules"` plus `fallback_reason` (`ai_not_configured`, `ai_error`, `ai_invalid_response` or `unknown_engine_setting`). No real AI backend exists yet; see `app/engine.py`.

## Voice features

- **Listen to call:** click the button, allow the microphone, and put the phone call on speakerphone. The score refreshes every few seconds. There are two ways it can transcribe:
  - **Browser mode** (default, Chrome or Edge): uses the browser's online speech service, so audio goes to the browser vendor.
  - **Same checks as typed messages.** Transcripts go through the same detector. Spoken links and numbers are rebuilt first ("wa dot me slash 659…", "dbs dash verify dot com", "plus six five nine one two…"), and common mishearings are corrected (Chinese 动结 → 冻结, 验证吗 → 验证码). Signals that only exist in writing, such as ALL CAPS, "L0CAL" or "Inst@llments", can't be heard, so a spoken version of such an ad scores somewhat lower.
  - **Spoken language** selector: pick the language being spoken (defaults to the page language). "Auto-detect" limits Whisper to English, Chinese, Malay and Tamil and prefers English, because accented English is often mistaken for Malay. Choosing the language explicitly is the most reliable.
  - **Private server mode** (tick "Transcribe on this server"): records 6-second segments and transcribes them on this machine with Whisper, so no online speech service is used. It needs `python -m app.install_audio`.
  - If browser mode fails with **"Speech error: network"** (the speech service can't be reached), the page switches to server mode automatically when it is installed. Common causes of the network error: no internet or a firewall/VPN/school network blocking it, or a browser without Google's speech service (Brave, Chromium builds, Firefox). Chrome or Edge on a normal connection works.
- **If an upload fails:** the error message now shows the real reason, and `python -m app.check_audio` prints the installed package versions (add a file path to also test decoding that file). Decoding uses PyAV directly, because `faster-whisper` 1.2.1 breaks with PyAV 19 (it passes an argument that version removed), which made every file fail on very new Python versions.
- **Upload recording:** upload WAV, MP3, M4A, OGG/OPUS, FLAC, AMR, WEBM and similar files (25 MB max). **WhatsApp voice notes work**: they are Opus audio in an Ogg container (`.opus`, `.ogg`, or older `.waptt`). Files with a missing or wrong extension are recognised from their content. The server transcribes them locally with faster-whisper (`/api/analyze-audio`; short live segments use `/api/transcribe`, which analyses and stores nothing) and runs the same detector. `POST /api/analyze-audio` (multipart: `file`, optional `sender`).
  - To get a voice note out of WhatsApp (steps vary by phone): on a phone, press and hold the voice note, then choose Share or Forward and save it to Files/Drive; on WhatsApp Web or Desktop, use the download option on the voice note. Then use **Upload recording**.

## Languages (English, 中文, Bahasa Melayu, தமிழ்)

Use the language selector at the top right. It translates the whole page and the explanations the server returns (red flags, content warnings, advice), and it is remembered in your browser. The detector also reads messages written in Chinese, Malay and Tamil (and mixed-language text), whichever language the page is in. The API takes `lang` (`en`, `zh`, `ms`, `ta`) on `POST /api/analyze`, and as a form field on `/api/analyze-audio`.

- Live listening uses the page language for speech recognition (`en-SG`, `zh-CN`, `ms-MY`, `ta-SG`). Recording upload auto-detects the language, but the default Whisper `base` model is weak on Tamil: set `WHISPER_MODEL=small` for better accuracy.
- Translations are in `app/i18n.py` (server text) and `static/index.html` (page text). Detection terms are in `ML_TEXT`, `ML_TOPIC_RULES`, `PROMO_ML` and `SALE_INTENT_ML` in `app/detector.py`.
- The translations and the Chinese, Malay and Tamil keyword lists were written for this prototype and have not been reviewed by native speakers. Tamil coverage in particular is basic, because Tamil words change form heavily. Please review and extend them before real use.
- Name masking in stored messages (for example "Dear John") only works for English greetings. Phone numbers, emails, long digit strings and URL paths are masked in every language.

## Deploy (public link)

### Render (free)

`render.yaml` deploys the app as a free Render web service in the Singapore region (Python 3.13, 512 MB RAM, 0.1 CPU). The app uses about 75 MB.

1. Sign up at [render.com](https://render.com) with your GitHub account (no credit card needed for the free plan).
2. Click **New** > **Blueprint**, give Render access to this repository, select it, and click **Apply**. Render reads `render.yaml`, generates the `SUREORNOT_SALT` secret and builds the app.
3. The link is shown on the service page, for example `https://sureornot.onrender.com`. Every push to `main` redeploys it.

On the free plan:
- Server-side speech-to-text is not installed (not enough memory or CPU for Whisper). Recording upload and "Transcribe on this server" are hidden; **Listen to call** still works through the browser's speech service (Chrome or Edge).
- The service sleeps after 15 minutes without visitors; the first visit after that takes about a minute.
- The disk is wiped on restart, so the anonymous database starts empty each time.

### Hugging Face Space (paid plan)

Hugging Face now requires a paid plan (PRO) for Docker Spaces. With one, the `Dockerfile` runs the full app including speech-to-text: create a Docker Space, then add the GitHub secret `HF_TOKEN` and variable `HF_SPACE` (for example `your-name/sureornot`), and `.github/workflows/deploy-space.yml` copies `main` to the Space on every push. Add a Space secret `SUREORNOT_SALT` with a long random value.

## Data storage (anonymous, write-only)


The app was renamed from Scam Shield. An existing `scamshield.db` or `.scamshield_salt` from before the rename keeps being used, and the old `SCAMSHIELD_DB` / `SCAMSHIELD_SALT` variable names still work. References to the government's ScamShield helpline (1799) and app are intentional: they point users to the official service.
Every analysis is saved to a local SQLite file, `sureornot.db`, created automatically on first start (git-ignored). Set `SUREORNOT_DB` to use another database such as Postgres.

| Table | Contents |
|---|---|
| `conversations` | topics, time (rounded to the hour), channel, source (`text_input`, `live_listen`, `audio_upload`), hashed sender, masked subject and content, audio file type, score, label, `scam_type`, detector version |
| `flags` | one row per red flag: category, weight, reason, masked evidence |
| `indicators` | phone/email hashes and link domains with `times_seen` and `times_flagged` |
| `conversation_indicators` | links conversations to indicators |

Privacy measures (`app/privacy.py`):
- No accounts, IP addresses, device IDs or session IDs are stored.
- Phone numbers, emails, long digit strings (OTPs, card numbers) and URL paths/queries are masked before saving. Names in greetings and sign-offs are masked on a best-effort basis.
- Senders are stored as a salted hash (`SUREORNOT_SALT`, or an auto-generated `.sureornot_salt` file). Hidden caller IDs are stored as `hidden`.
- Audio is never stored. Live listening saves once when you stop, not on every refresh.
- The Analyze button stays disabled until there is message text, and the server also refuses to store an empty message, so there are no empty rows. Sample messages from the demo buttons are never stored (the server recognises them, see `app/samples.py`).
- No API endpoint reads stored data back.
- If your database already contains sample messages from before this change, remove them with `python -m app.purge_samples` (a dry run that shows the count), then `python -m app.purge_samples --delete`.
- Masking is pattern-based and will miss some details, so the UI asks users not to paste personal information.

## Risk tiers

The score always maps to one of four tiers (edit `TIERS` in `app/detector.py` to change the ranges):

| Score | Tier | Colour |
|---|---|---|
| 0–24 | Low risk | green |
| 25–49 | Caution | yellow |
| 50–74 | Suspicious | orange |
| 75–100 | Likely scam | red |

Two content classes can replace the tier name on the badge while the tier stays visible underneath: **spam / promotional** (blue) for marketing messages that don't look like scams, and **illegal / harmful content** (purple) for offers to sell illegal or banned goods (vapes, drugs, counterfeit goods).

## What it checks (`app/detector.py`)

| Area | Examples |
|---|---|
| Message text | urgency, threats, requests for passwords/OTP/PIN, gift card/crypto payments, prizes, secrecy, delivery fees, fake job/investment offers |
| Links | raw IPs, URL shorteners, punycode, `@` tricks, high-abuse TLDs, brand lookalikes (`paypa1.com`, `chase-secure-login.xyz`). Brands are matched as words of the host, not substrings: short brands (`ups`, `irs`, `dhl`, `usps`) only as a whole word, five-letter brands also at the start of a word (`applesupport`), longer brands anywhere (`mypaypal-login`). Any listed brand's own domain is never checked against the others, so `groups.google.com`, `pineapple.com` and `firstbank.com` are clean |
| Caller ID / phone | **overseas numbers** (anything that isn't a Singapore +65 number, in the sender field, the message body or a `wa.me` link; see `phone_origin()`),  hidden or unknown, short codes, "one-ring" callback prefixes, fake-looking numbers |
| Risky topics (content warnings) | gambling/betting, counterfeit goods, loans and lending, illegal activity, adult content and sextortion, age-restricted products (vaping, tobacco, alcohol, cannabis), self-harm |
| Too good to be true | unrealistic pay (for example $500 a day or $200 an hour, with thresholds in `PAY_LIMITS`), guaranteed or impossible investment returns, guaranteed loan approval with no fees or checks (only inside loan messages), and "licensed moneylender" claims in an SMS or chat ad. Several different promises in one message add up |
| Unverified business | a promotional or risky offer whose only contact is a WhatsApp/Telegram link or a personal mobile number, with no website, company name (Pte Ltd, UEN) or licence |
| Singapore government impersonation | lookalike domains (`iras-refund.top`, `gst-voucher-sg.top`, `iras.gov.sg.refund-now.com`; official `.gov.sg` addresses are never flagged), payout / rebate / voucher claims, and agency names (IRAS, CPF, ICA, LTA, SPF, Singpass...) paired with a link or phone number. Advice follows the official guidance: government SMS comes from the `gov.sg` sender ID and never asks you to reply or open a non-.gov.sg link, and the ScamShield helpline is 1799 |
| Impersonation and stranger openers | "Hi Mum, this is my new number, send money" (family), "I'm your boss, buy gift cards", "wrong number" openers, quick friendliness (romance pattern) and investment pitches from strangers. A father saying "I'll transfer you the money" or a friend saying "wrong time" is not flagged |
| Spoken scam calls | wording that shows up in phone-call transcripts: "your account has been locked, pay $1000 to unlock it", "transfer your savings to a safe account", "you are involved in a criminal case", "read out the OTP", "install AnyDesk", a parcel "containing illegal items", "thirty percent a month" (spoken numbers are turned into digits). Mandarin written in Traditional characters, which Whisper often produces, is converted to Simplified (`zhconv`) before matching. Ordinary calls (clinic reminders, "I'll pay you $20 to unlock my phone", "press 1 for English") stay low |
| Fake kidnapping / hostage scams | "we have your daughter… transfer $10,000… don't call the police", a cloned voice crying "some men took me, please pay them", ransom demands, and the Singapore "staged kidnapping" script where a fake official asks the victim to film themselves tied up. Works in Chinese (including Traditional), Malay and Tamil. A school nurse saying "we have your son in the sickroom" or a chat about a kidnapping in the news is not flagged. The advice tells people to hang up and call the family member directly on their own number |
| Promotion and obfuscation | marketing wording ("special offer", "low rates", "apply now"); two or more hits without strong scam signals gives the `spam` label. Digits or symbols swapped for letters ("L0CAL", "Inst@llments") and words run together to dodge filters ("NoDepositNoFee") are flagged separately; run-together text is also un-glued so the normal rules can read it |
| Email sender | brand named in display name (as a word, so "Support Groups" isn't UPS) or body but sent from a free or unrelated domain, lookalike sender domains |
| Context for single words | a credential, payment, prize or authority word on its own ("I forgot my wifi password", "bitcoin prices", "Congratulations on the baby", "the government announced") doesn't count as a scam signal. Credential and payment words get full weight when something is asked for ("send us the OTP", "pay in bitcoin", "请提供验证码", "bayar dengan bitcoin"), when the message has a link, or when another scam signal is present; otherwise they score 10. Lone prize greetings and authority words (without "this is…" / "I'm calling from…") are dropped. Urgency alone doesn't count as context. Requests that are negated ("do not share this OTP") don't count |
| Safety notices | genuine one-time-code messages ("Chase will never ask for this code", "Do not share this OTP with anyone", "If you didn't request this", "请勿告诉他人", "Jangan kongsi kod ini", "யாருடனும் பகிர வேண்டாம்") have their credential and "secrecy" flags removed, unless the message also has a link or asks for the code |

The detector is tuned for a **Singapore context** (for example, vapes are banned and licensed moneylenders may not solicit loans by SMS). Risky topics are always shown as content warnings. A plain mention scores low (for example "my cousin got fined for vaping" scores 25), while sale or promotional wording on top of the topic scores much higher (a vape ad scores 78 and is labelled `harmful`). Offers of crime services such as money mule recruitment or stolen cards score high on their own. Self-harm shows a support message with crisis lines, never raises the score, and its text is not stored. Weights are in `TOPIC_RULES`; promo and sale wording is in `PROMO_RULES` and `SALE_INTENT`.

Scores combine as `1 - prod(1 - weight)`, so several weak signals add up and one strong signal already scores high. Weights and patterns are at the top of `detector.py`.

## Ideas for next steps

- Add an LLM second opinion behind an optional API key.
- Real call screening through Twilio (forward suspicious calls to a number you own).
- Train a classifier on the SMS Spam Collection and blend it with the rules.
- Check links against Google Safe Browsing or PhishTank, and domain age via WHOIS.
- Look up phone numbers in a reported-numbers database.
- Build a browser extension or a share-sheet target for phones.
