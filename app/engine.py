"""Engine selection: AI scorer by default, static rules as the fallback.

`analyze_message()` is what the API calls. The rules in `detector.analyze()`
always run, because they are fast, local and give the explainable flags. When
the AI engine is selected, a backend produces the final score on top of them.
If the AI is unavailable or misbehaves, the rules result is returned and
`fallback_reason` says why.

Config: `SCAM_ENGINE` is `rules` (default) or `ai`. It is read on every call.

AI backend contract: a callable `backend(text, sender, subject, channel,
rules_result) -> dict` with a numeric `score` from 0 to 100 and an optional
string `summary`. It must enforce its own network timeout and raise on failure
(`TimeoutError` or any other exception). No real backend exists yet; set
`AI_BACKEND` to one.
"""
from __future__ import annotations

import logging
import math
import os
from typing import Callable, Optional

from .detector import ADVICE, Flag, _advice_ids, analyze, tier_for

log = logging.getLogger(__name__)

AI_BACKEND: Optional[Callable[..., dict]] = None

MAX_SUMMARY = 500

# Content classes the rules assign on top of the score tier. The AI only judges
# risk, so these are kept when the AI score replaces the rules score.
CONTENT_LABELS = {"spam", "harmful"}


def _engine_setting() -> tuple[str, Optional[str]]:
    """Return (requested engine, fallback reason if the setting is unusable)."""
    value = os.environ.get("SCAM_ENGINE", "rules").strip().lower() or "rules"
    if value in {"rules", "ai"}:
        return value, None
    return "rules", "unknown_engine_setting"


def _valid_score(value) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and 0 <= value <= 100)


def analyze_message(text: str = "", sender: str = "", subject: str = "", channel: str = "message") -> dict:
    result = analyze(text, sender, subject, channel)
    requested, reason = _engine_setting()
    if requested == "rules":
        result["engine"] = "rules"
        if reason:
            result["fallback_reason"] = reason
        return result

    if AI_BACKEND is None:
        return _fallback(result, "ai_not_configured")
    try:
        answer = AI_BACKEND(text, sender, subject, channel, dict(result))
    except Exception:
        # Includes TimeoutError. Never log the message text.
        log.warning("AI backend failed, falling back to rules", exc_info=True)
        return _fallback(result, "ai_error")
    if not isinstance(answer, dict) or not _valid_score(answer.get("score")):
        log.warning("AI backend returned an invalid response, falling back to rules")
        return _fallback(result, "ai_invalid_response")

    score = round(answer["score"])
    tier = tier_for(score)
    label = result["label"] if result["label"] in CONTENT_LABELS else tier
    advice_ids = _advice_ids(label, [Flag(**f) for f in result["flags"]], result["topics"])
    result.update(
        engine="ai",
        rules_score=result["score"],
        score=score,
        tier=tier,
        label=label,
        advice_ids=advice_ids,
        advice=[ADVICE[i] for i in advice_ids],
    )
    summary = answer.get("summary")
    if isinstance(summary, str) and summary.strip():
        result["summary"] = summary.strip()[:MAX_SUMMARY]
    return result


def _fallback(result: dict, reason: str) -> dict:
    result["engine"] = "rules"
    result["fallback_reason"] = reason
    return result
