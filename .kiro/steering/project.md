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

1. **False positives.**
   - Brand names are matched as substrings of the whole host, so `groups.google.com` matches "ups" and `pineapple.com` matches "apple".
   - Single keywords ("password", "bitcoin", "congratulations", "government", "CEO") score as suspicious even when nothing is being asked for.
   - A genuine bank code text that says "we will never ask for this code" is flagged.
2. **Misses.** Each text rule counts only its first match, which under-scores prize scams. Some wordings aren't covered, for example "account is locked".

The proposed fix for item 1 is below. The pivot no longer blocks it (see "Engine architecture"), so it can proceed as its own PR.

- Split the host into tokens on `.` and `-`.
- Match a brand only as a whole token, as the start of a token, or after leetspeak substitution. Short brands (`ups`, `irs`, `dhl`) match only as whole tokens.
- Skip brand checks when the domain belongs to any listed brand.
- For credentials and payment terms, require a request ("send", "share", "read me", "pay with" and similar) before giving full weight. A bare mention gets a small weight.
- Treat safety wording such as "will never ask for this code" as lowering the risk.

## Engine architecture (decided)

Scam Shield becomes a hybrid with two engines:

- **Default: AI-integrated scorer.** An LLM produces the risk judgement. The rule flags are passed to it as input and are kept in the response as the explainable evidence.
- **Fallback: the static rules.** They answer when the AI is not configured, times out, errors or returns unparsable output. The rules stay a permanent, maintained engine, so rule fixes are not wasted work.
- The response reports which engine answered (`"engine": "ai" | "rules"`). The engine is chosen by config (for example `SCAM_ENGINE=ai|rules`), and `rules` is the default until an AI backend is configured, so CI and local runs stay offline.
- The first AI backend is a **hosted LLM**, to test whether the approach works. Tests fake the AI call, as they fake `transcribe_bytes`, and coverage stays at 100%.
- Because text then leaves the machine, the UI claim "runs locally, nothing is stored" must be changed (and the user informed) before the AI engine is enabled.

PR sequence, one concern each:

1. Scorer interface, engine selection and fallback, with a fake AI backend in tests.
2. Real hosted-LLM backend.
3. UI: show the engine used, and update the privacy copy.
4. Rule fixes (known issues 1 and 2). These can run in parallel with the others.

## On hold

- **Labelled data and the self-improving feedback loop.** Not needed while testing whether the hosted-LLM approach works. When it is revisited: use a supervised loop, not reinforcement learning (retrieve similar labelled examples into the prompt, or retrain a small classifier on a schedule), and review user feedback before use to prevent poisoning.
- Hackathon demo versus longer-term product is not decided. It affects data governance and retraining infrastructure, which are on hold.

## Open decisions

- Which hosted LLM provider and model, and how the API key is supplied (environment variable, never committed).
- When a sender is a whole-word brand on an unrelated domain (`apple-farm.com`, `chasebank.com`), should it get a lower weight or no flag at all? Undecided.
