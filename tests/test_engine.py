"""Engine selection and fallback. The AI backend is always a fake (see conftest.py)."""
import logging

import pytest

from app import engine
from app.detector import analyze

SCAM = dict(text="Your account will be suspended. Verify at http://paypa1.xyz now.",
            sender="+1 809 555 0101", subject="Final notice", channel="sms")


def run(**kw):
    return engine.analyze_message(**{**SCAM, **kw})


def test_default_is_rules_without_fallback_reason():
    r = run()
    assert r["engine"] == "rules"
    assert "fallback_reason" not in r
    assert {k: v for k, v in r.items() if k != "engine"} == analyze(**SCAM)


def test_rules_setting_ignores_a_configured_backend(monkeypatch):
    called = []
    monkeypatch.setattr(engine, "AI_BACKEND", lambda *a: called.append(a))
    monkeypatch.setenv("SCAM_ENGINE", "rules")
    assert run()["engine"] == "rules"
    assert called == []


@pytest.mark.parametrize("value", ["gpt", "AI-ish"])
def test_unknown_setting_uses_rules_and_says_so(monkeypatch, value):
    monkeypatch.setenv("SCAM_ENGINE", value)
    r = run()
    assert (r["engine"], r["fallback_reason"]) == ("rules", "unknown_engine_setting")


@pytest.mark.parametrize("value", ["", "  "])
def test_blank_setting_means_rules(monkeypatch, value):
    monkeypatch.setenv("SCAM_ENGINE", value)
    r = run()
    assert r["engine"] == "rules" and "fallback_reason" not in r


def test_setting_is_case_insensitive(fake_ai, monkeypatch):
    fake_ai({"score": 10})
    monkeypatch.setenv("SCAM_ENGINE", " AI ")
    assert run()["engine"] == "ai"


def test_ai_without_backend_falls_back(monkeypatch):
    monkeypatch.setenv("SCAM_ENGINE", "ai")
    monkeypatch.setattr(engine, "AI_BACKEND", None)
    r = run()
    assert (r["engine"], r["fallback_reason"]) == ("rules", "ai_not_configured")
    assert r["score"] == analyze(**SCAM)["score"]


def test_ai_score_replaces_rules_score_and_keeps_flags(fake_ai):
    calls = fake_ai({"score": 91.6, "summary": "  Looks like phishing.  "})
    r = run()
    rules = analyze(**SCAM)
    assert r["engine"] == "ai"
    assert r["score"] == 92 and r["label"] == r["tier"] == "likely_scam"
    assert r["rules_score"] == rules["score"]
    assert r["flags"] == rules["flags"]
    assert r["urls"] == rules["urls"]
    assert r["summary"] == "Looks like phishing."
    assert "fallback_reason" not in r
    # the backend receives the message fields and the rules result
    (text, sender, subject, channel, rules_result), = calls
    assert (text, sender, subject, channel) == tuple(SCAM.values())
    assert rules_result == rules


def test_ai_can_lower_a_rules_score(fake_ai):
    fake_ai({"score": 5})
    r = run()
    assert r["score"] == 5 and r["label"] == "low_risk"
    assert r["rules_score"] > 5
    assert r["tier"] == "low_risk"
    # advice follows the AI label: no "report" tip for a low-risk verdict
    assert "report" in analyze(**SCAM)["advice_ids"]
    assert "report" not in r["advice_ids"]
    assert r["advice"] == [engine.ADVICE[i] for i in r["advice_ids"]]


@pytest.mark.parametrize("score, label", [(0, "low_risk"), (24, "low_risk"), (25, "caution"), (49, "caution"),
                                          (50, "suspicious"), (74, "suspicious"), (75, "likely_scam"), (100, "likely_scam")])
def test_label_follows_the_rules_tiers(fake_ai, score, label):
    fake_ai({"score": score})
    r = run()
    assert r["label"] == r["tier"] == label


@pytest.mark.parametrize("text, content_label", [
    ("BIG SALE!!! LIMITED TIME OFFER, 50% OFF, SHOP NOW, FREE SHIPPING!!!", "spam"),
    ("Selling vapes and pods, cheap, PM me to buy", "harmful"),
])
def test_rules_content_label_is_kept_over_ai_tier(fake_ai, text, content_label):
    kw = dict(text=text, sender="", subject="", channel="message")
    assert analyze(**kw)["label"] == content_label
    fake_ai({"score": 80})
    r = engine.analyze_message(**kw)
    assert (r["label"], r["tier"], r["score"]) == (content_label, "likely_scam", 80)


@pytest.mark.parametrize("extra", [{}, {"summary": ""}, {"summary": "   "}, {"summary": 7}, {"summary": None}])
def test_missing_or_unusable_summary_is_omitted(fake_ai, extra):
    fake_ai({"score": 50, **extra})
    assert "summary" not in run()


def test_long_summary_is_truncated(fake_ai):
    fake_ai({"score": 50, "summary": "x" * 5000})
    assert len(run()["summary"]) == engine.MAX_SUMMARY


@pytest.mark.parametrize("exc", [TimeoutError("slow"), RuntimeError("boom"), ConnectionError("down")])
def test_backend_errors_fall_back_to_rules(fake_ai, exc, caplog):
    fake_ai(exc)
    with caplog.at_level(logging.WARNING, logger="app.engine"):
        r = run()
    assert (r["engine"], r["fallback_reason"]) == ("rules", "ai_error")
    assert r["score"] == analyze(**SCAM)["score"]
    assert "paypa1" not in caplog.text  # message text is never logged


@pytest.mark.parametrize("answer", [
    None, "92", [92], {}, {"score": None}, {"score": "92"}, {"score": True},
    {"score": -1}, {"score": 101}, {"score": float("nan")}, {"score": float("inf")},
])
def test_invalid_backend_responses_fall_back(fake_ai, answer):
    fake_ai(answer)
    r = run()
    assert (r["engine"], r["fallback_reason"]) == ("rules", "ai_invalid_response")
    assert r["score"] == analyze(**SCAM)["score"]


def test_backend_cannot_mutate_the_rules_result(monkeypatch):
    def evil(*args):
        args[4]["score"] = 0
        args[4]["flags"].clear()
        return {"score": 10}
    monkeypatch.setattr(engine, "AI_BACKEND", evil)
    monkeypatch.setenv("SCAM_ENGINE", "ai")
    r = run()
    assert r["rules_score"] == analyze(**SCAM)["score"]
