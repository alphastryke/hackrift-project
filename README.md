# Scam Shield (hackathon prototype)

Paste an SMS, chat message, email or call transcript, plus the sender (phone number, caller ID or email address). The app returns a 0-100 risk score, a label (`low_risk`, `suspicious`, `likely_scam`), the red flags it found, and advice.

## Run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open http://localhost:8000. API docs are at http://localhost:8000/docs.

## API

`POST /api/analyze`

```json
{"text": "...", "sender": "+1 876 555 0142", "subject": "", "channel": "sms"}
```

`channel` is one of `message`, `sms`, `email`, `call`. Response: `score`, `label`, `flags[]` (`category`, `weight`, `reason`, `evidence`), `urls`, `phones`, `advice`.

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
- Train a classifier on the SMS Spam Collection and blend it with the rules.
- Check links against Google Safe Browsing or PhishTank, and domain age via WHOIS.
- Look up phone numbers in a reported-numbers database.
- Build a browser extension or a share-sheet target for phones.
