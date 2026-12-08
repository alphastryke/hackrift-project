---
inclusion: always
---

# Scam Shield: project steering

## What this is

Scam Shield is a hackathon prototype. You paste an SMS, chat message, email or call transcript plus the sender, and it returns a 0-100 risk score, a label (`low_risk` under 35, `suspicious` 35-64, `likely_scam` 65 and up), the red flags it found, and advice.

- `app/detector.py`: the rule-based detector. Regex text rules, URL, phone and email-sender checks. Weights combine as `1 - prod(1 - w)`.
- `app/main.py`: FastAPI app. `POST /api/analyze`, `POST /api/analyze-audio`, `GET /api/health`, and `/` serving the UI.
- `app/transcribe.py`: optional speech-to-text with faster-whisper (`requirements-audio.txt`, Python 3.9-3.13).
- `static/index.html`: single-page vanilla-JS UI, including live call listening through the browser's SpeechRecognition API.

## Git and PR workflow

- `main` is the default branch and the base for all PRs. Never commit directly to `main`.
- `feature/scam-detector-prototype` is the original prototype branch. It is kept for history; don't target it.
- Open one PR per concern, so a breakage can be traced to one change and each step is clear in the history. For example, test and CI setup goes in one PR, and detector logic changes go in a separate one.
- Split work within a PR into focused commits with imperative subject lines ("Add …", "Fix …").
- Use branch prefixes: `feature/`, `fix/`, `docs/`.

## Testing conventions

- Run `pip install -r requirements-dev.txt`, then `pytest`. CI (`.github/workflows/ci.yml`) runs the same suite on Python 3.10-3.13 for every PR and every push to `main`, with a coverage report.
- Tests never load the Whisper model. API tests fake `transcribe.transcribe_bytes` with the `fake_transcript` fixture in `tests/conftest.py`.
- Record known detection mistakes as tests marked `xfail`. `xfail_strict = true` is set in `pytest.ini`, so a fix that makes one pass fails the suite until its marker is removed. When you fix one of these:
  1. remove its `xfail` marker;
  2. move the case into the regular scam or legitimate sample lists;
  3. update "Known limitations" in the README.
- Keep line coverage of `app/` at 100%. Add tests with any behaviour change.
- Don't commit `.venv/`, `.pytest_cache/` or `__pycache__/`.

## Known issues, in priority order

1. **Slow regexes (denial-of-service risk).** `URL_RE` and `EMAIL_RE` backtrack quadratically on long runs of letters, digits, dots or hyphens. A 20,000-character `a.a.a.…` input takes about 10 s, and `/api/analyze` accepts that length. The cases are in `tests/test_performance.py`. Fix this first, in its own PR.
2. **False positives.**
   - Brand names are matched as substrings of the whole host, so `groups.google.com` matches "ups" and `pineapple.com` matches "apple".
   - Single keywords ("password", "bitcoin", "congratulations", "government", "CEO") score as suspicious even when nothing is being asked for.
   - A genuine bank code text that says "we will never ask for this code" is flagged.
3. **Misses.** Each text rule counts only its first match, which under-scores prize scams. Some wordings aren't covered, for example "account is locked".

The proposed fix for item 2 is below. It is on hold; see "Open decisions".

- Split the host into tokens on `.` and `-`.
- Match a brand only as a whole token, as the start of a token, or after leetspeak substitution. Short brands (`ups`, `irs`, `dhl`) match only as whole tokens.
- Skip brand checks when the domain belongs to any listed brand.
- For credentials and payment terms, require a request ("send", "share", "read me", "pay with" and similar) before giving full weight. A bare mention gets a small weight.
- Treat safety wording such as "will never ask for this code" as lowering the risk.

## Open decisions

- **AI pivot.** The team is assessing a move to an AI-based detector that improves itself. The current recommendation:
  - A hybrid: keep the rules as fast, explainable signals and a fallback, and add an AI score on top.
  - "Self-improvement" as a supervised feedback loop, not reinforcement learning. Either retrieve similar labelled examples into an LLM prompt, or retrain a small classifier on a schedule. Review user feedback before using it, to prevent poisoning.
  - Questions still open: does it have to run fully locally (the UI currently promises "runs locally, nothing is stored")? Where does labelled data come from? Is this a hackathon demo or a longer-term product?
- **Until the pivot is decided, hold detector false-positive fixes.** The slow-regex fix is independent of the pivot and can go ahead.
- When a sender is a whole-word brand on an unrelated domain (`apple-farm.com`, `chasebank.com`), should it get a lower weight or no flag at all? Undecided.
