---
inclusion: always
---

# SureOrNot: project steering

## What this is

SureOrNot is a hackathon prototype, tuned for Singapore. You paste an SMS, chat message, email or call transcript plus the sender, or upload or live-listen to a call, and it returns a 0-100 risk score, a tier, a label, the red flags it found, content warnings and advice. It reads English, Chinese, Malay and Tamil.

- **Tiers** (`detector.TIERS`): `low_risk` under 25, `caution` 25-49, `suspicious` 50-74, `likely_scam` 75 and up. `label` is the tier, except that the rules can set the content labels `spam` (promotional) or `harmful` (illegal or banned goods) instead.
- `app/engine.py`: `analyze_message()`, which the API calls. It always runs the rules, then optionally an AI scorer (see "Engine architecture").
- `app/detector.py`: the rule-based detector (`DETECTOR_VERSION`). Regex text rules in four languages, URL, phone and email-sender checks, risky topics, government and family/boss impersonation, spoken-text clean-up (spoken links and numbers, speech-recognition mishearings). Weights combine as `1 - prod(1 - w)`. Advice is returned as `advice_ids` plus English `advice`.
- `app/main.py`: FastAPI app. `POST /api/analyze`, `POST /api/analyze-audio`, `POST /api/transcribe` (live-listen segments, analyses and stores nothing), `GET /api/samples`, `GET /api/audio-status`, `GET /api/health`, and `/` serving the UI.
- `app/db.py`, `app/privacy.py`: every analysis is stored anonymised and write-only (SQLite `sureornot.db` by default, `SUREORNOT_DB` to override; an existing `scamshield.db` and the old `SCAMSHIELD_*` variable names still work). Text is masked, senders are salted hashes (`SUREORNOT_SALT`), times are rounded to the hour, self-harm text is withheld, sample messages and `save: false` requests are not stored. Nothing in the API reads stored data back.
- `app/i18n.py`: translations of flag reasons, warnings and advice (`lang` = `en`, `zh`, `ms`, `ta`). Not yet reviewed by native speakers.
- `app/samples.py`: demo messages for the UI's sample buttons; never stored. `app/purge_samples.py` removes ones saved before that rule.
- `app/transcribe.py`: optional speech-to-text with faster-whisper. Install with `python -m app.install_audio`; diagnose with `python -m app.check_audio`.
- `static/index.html`: single-page vanilla-JS UI in four languages, with live call listening (browser speech service, or "Transcribe on this server" mode).

## Naming

- The app is called **SureOrNot**. Don't use "Scam Shield" or "ScamShield" as its name: ScamShield is the Singapore government's anti-scam service.
- Mentions of the government's ScamShield helpline (1799) and app in advice text are intentional and must stay, because they send users to the real service.

## Git and PR workflow

- `main` is the default branch and the base for all PRs. Never commit directly to `main`.
- `feature/scam-detector-prototype` is the original prototype branch. It is fully merged into `main` (PR #6) and kept for history. Don't target it or develop on it; new app work branches from `main`.
- Open one PR per concern, so a breakage can be traced to one change and each step is clear in the history. For example, test and CI setup goes in one PR, and detector logic changes go in a separate one.
- Split work within a PR into focused commits with imperative subject lines ("Add …", "Fix …").
- Use branch prefixes: `feature/`, `fix/`, `docs/`.

## Testing conventions

- Run `pip install -r requirements-dev.txt`, then `pytest`. CI (`.github/workflows/ci.yml`) runs the same suite on Python 3.10-3.13 for every PR and every push to `main`, with a coverage report.
- Tests never load the Whisper model or call an AI service. API tests fake `transcribe.transcribe_bytes` with the `fake_transcript` fixture, and the AI backend with the `fake_ai` fixture (both in `tests/conftest.py`). An autouse fixture unsets `SCAM_ENGINE`, so tests start on the rules engine.
- Tests write to a temporary database (`SUREORNOT_DB` and `SUREORNOT_SALT` are set in `tests/conftest.py`). API tests that check storage use the `saved` fixture in `tests/test_api.py`.
- Record known detection mistakes as tests marked `xfail`. `xfail_strict = true` is set in `pytest.ini`, so a fix that makes one pass fails the suite until its marker is removed. When you fix one of these:
  1. remove its `xfail` marker;
  2. move the case into the regular scam or legitimate sample lists;
  3. update "Known limitations" in the README.
- Target: line coverage of `app/` at 100%. Add tests with any behaviour change. Currently about 77%, because the prototype code merged in PR #6 is only partly tested (see "Known issues"). CI reports coverage but does not enforce a minimum.
- Don't commit `.venv/`, `.pytest_cache/`, `__pycache__/`, `.coverage`, `*.db`, `.sureornot_salt` or `.scamshield_salt`.

## Known issues, in priority order

1. **False positives** (tests marked `xfail` in `tests/test_detector.py` and `tests/test_checks.py`; scores below are on current `main`).
   - **Brand substrings in link hosts** (`analyze_url`, 0.6). The brand check strips dots and hyphens from the whole host and looks for each brand as a substring, so `groups.google.com` and `groups.io` match "ups", `pineapple.com` matches "apple", and `firstbank.com` and `virsa.com` match "irs". A real brand domain only skips its own brand, so `groups.google.com` is still checked against "ups".
   - **Brand substrings in email display names** (`analyze_email_sender`, 0.55). `b in display` is a plain substring test, so "Support Groups <help@gmail.com>" claims to be UPS and "Mary Pineapple <mary@outlook.com>" claims to be Apple. Not yet covered by an `xfail` test.
   - **Multilingual patterns fire once per rule instead of once per category** (`analyze`, `_ml_match`). `ML_TEXT` is keyed by category, but `TEXT_RULES` has two `payment` rules. When the English pattern of the 0.65 "Demands payment to unlock…" rule doesn't match, its fallback is the whole multilingual `payment` pattern, which includes the bare word "bitcoin". So "Did you read that article about bitcoin prices?" gets both payment flags (0.65 and 0.5) and scores 82, `likely_scam`. Not yet covered by its own test (the `bitcoin_chat` `xfail` case hits it).
   - **Bare keywords with no request.** "password" (45, `caution`), "verification code", "government" plus "Congratulations" (52, `suspicious`), "urgent" plus "CEO" (36, `caution`) score even when nothing is asked for.
   - **Safety wording is not used.** A genuine bank code text that says "Chase will never ask for this code" scores 59, `suspicious` (credentials 0.45, plus callback 0.25 because credentials counts as an alarming flag).
2. **Misses.** Each text rule counts only its first match, which under-scores prize scams (`prize_undercounted`). ("Account is locked" is now detected.)
3. **Test coverage gap.** About 77% of `app/`. Largest gaps: `check_audio.py`, `install_audio.py`, `purge_samples.py` (untested), `i18n.py` (about 40%), and newer branches in `detector.py`, `db.py`, `privacy.py`, `transcribe.py` and `main.py`. Close it in its own PR.

The proposed fix for item 1. Each bullet group can be its own PR, in this order, with its `xfail` cases moved to the regular lists as they start passing:

1. **Brand matching** (`analyze_url`, `analyze_email_sender`).
   - Split the host into tokens on `.`, `-` and `_`, as `gov_lookalike()` already does.
   - Match a brand only as a whole token, as the start of a token (`paypal-secure`, `applesupport`), or after leetspeak substitution (`paypa1`). Short brands (four letters or fewer: `ups`, `usps`, `irs`, `dhl`) match only as whole tokens.
   - Skip all brand checks when the registrable domain belongs to any listed brand, not only the brand being tested.
   - In email display names, match brands as whole words (`\b{brand}\b`), as the body check already does.
   - Keep the existing one-edit misspelling check for brands of five or more letters.
2. **Multilingual fallback once per category** (`analyze`). Apply `_ml_match(cat, …)` to only one rule per category (the first, lowest-weight one), or split `ML_TEXT["payment"]` into an "unlock fee" pattern and an "unusual payment method" pattern that map to the matching English rules. Add a test that a bare "bitcoin" adds at most one payment flag.
3. **Request context for credentials and payment terms** (`TEXT_RULES`). The credentials rule already has a "(tell|give|read|share|send|provide|confirm) me…" alternative; make that the full-weight (0.45) match, and give a bare mention of a credential or payment term a small weight (around 0.1). Do the same for the multilingual patterns where the request verbs are known.
4. **Safety wording lowers the risk.** Phrases such as "will never ask for this code", "do not share this code", "if you didn't request this" remove the bare-credential flag (or cut it to near zero), as long as there is no request for the code and no link. A safety notice alone must not make the callback rule fire.
5. **Lone authority or prize words** (`impersonation`, `prize`). "government", "CEO" and "Congratulations" count only with another scam signal (a link, a phone number to call, a request, a payment term); on their own they add nothing.

Check each change against the scam samples in `tests/test_detector.py` and `app/samples.py`, so fixing false positives doesn't create misses.

## Engine architecture (decided)

SureOrNot is a hybrid with two engines:

- **Default: AI-integrated scorer.** An LLM produces the risk score. The rule flags are passed to it as input and kept in the response as the explainable evidence.
- **Fallback: the static rules.** They answer when the AI is not configured, times out, errors or returns an invalid score. The rules stay a permanent, maintained engine, so rule fixes are not wasted work.
- The first AI backend is a **hosted LLM**, to test whether the approach works.

Done (PR #5, `app/engine.py`):

- `SCAM_ENGINE` = `rules` (default) or `ai`, read on every call. Unknown values fall back to rules.
- The backend is `engine.AI_BACKEND`: a callable `(text, sender, subject, channel, rules_result) -> {"score": 0-100, "summary": optional str}`. It must enforce its own network timeout and raise on failure. **No real backend exists yet**, so `ai` mode currently falls back with `ai_not_configured`.
- Responses have `engine` (`ai` or `rules`). AI responses also have `rules_score` and optional `summary` (max 500 chars). Fallbacks have `fallback_reason`: `ai_not_configured`, `ai_error`, `ai_invalid_response` or `unknown_engine_setting`.
- With an AI score, `tier` follows the AI score using `TIERS`; `label` follows it too, except that rules content labels `spam` and `harmful` are kept. `advice_ids` and `advice` are rebuilt from the new label.
- Stored rows scored by the AI have `detector_version` `ai+<DETECTOR_VERSION>`.
- Message text is never logged on AI failure.

Remaining PRs, one concern each:

1. Real hosted-LLM backend plugged into `engine.AI_BACKEND`, with the API key from an environment variable (never committed).
2. UI: show the engine used, and update the privacy notice. The current notice says analysed messages are "saved anonymously"; with the AI engine on, it must also say that text is sent to the LLM provider.
3. Rule fixes (known issues 1 and 2). Can run in parallel with the others.
4. Test coverage (known issue 3).

## On hold

- **Labelled data and the self-improving feedback loop.** Not needed while testing whether the hosted-LLM approach works. When it is revisited: use a supervised loop, not reinforcement learning (retrieve similar labelled examples into the prompt, or retrain a small classifier on a schedule), and review user feedback before use to prevent poisoning.
- Hackathon demo versus longer-term product is not decided. It affects data governance and retraining infrastructure, which are on hold.

## Open decisions

- Which hosted LLM provider and model to use.
- Whether text sent to the LLM should be the raw message or the masked version from `privacy.mask_text()`.
- When a sender is a whole-word brand on an unrelated domain (`apple-farm.com`, `chasebank.com`), should it get a lower weight or no flag at all? Undecided.
