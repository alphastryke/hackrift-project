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

from .detector import _advice, Flag, analyze, label_for

log = logging.getLogger(__name__)

AI_BACKEND: Optional[Callable[..., dict]] = None

MAX_SUMMARY = 500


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
    label = label_for(score)
    result.update(
        engine="ai",
        rules_score=result["score"],
        score=score,
        label=label,
        advice=_advice(label, [Flag(**f) for f in result["flags"]]),
    )
    summary = answer.get("summary")
    if isinstance(summary, str) and summary.strip():
        result["summary"] = summary.strip()[:MAX_SUMMARY]
    return result


def _fallback(result: dict, reason: str) -> dict:
    result["engine"] = "rules"
    result["fallback_reason"] = reason
    return result
