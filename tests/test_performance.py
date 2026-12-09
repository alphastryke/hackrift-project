"""Time limits for analyze() on inputs up to the API's 20,000-character maximum.

/api/analyze runs the detector in FastAPI's thread pool, so a slow input ties up
a worker thread. A handful of such requests can stall the whole server.
"""
import time

import pytest

from app.detector import analyze

MAX_TEXT = 20000
BUDGET_SECONDS = 0.5


def elapsed(text):
    start = time.perf_counter()
    analyze(text, sender="+1 415 555 0142", subject="Final notice", channel="sms")
    return time.perf_counter() - start


def fill(chunk):
    return (chunk * (MAX_TEXT // len(chunk) + 1))[:MAX_TEXT]


@pytest.mark.parametrize("text", [
    fill("URGENT: your account will be suspended. Verify at http://paypa1.xyz or call 1-800-555-0199. "),
    fill("Hello, see you at lunch tomorrow. "),
    fill("!?"),
    fill("1 "),
    # many keyword matches, each checked for a nearby negation or self-introduction
    fill("never send your password. "),
    fill("Our CEO and the police. "),
    fill("请勿提供验证码。"),
    fill("உங்கள் கடவுச்சொல் அனுப்ப வேண்டாம். "),
], ids=["scam_text", "plain_text", "punctuation", "spaced_digits",
        "negated_requests", "authority_words", "zh_negated_requests", "ta_negated_requests"])
def test_realistic_input_within_budget(text):
    assert elapsed(text) < BUDGET_SECONDS


# Pathological inputs. Before the fix these took about 10 s, 2.7 s and 1.8 s:
# URL_RE and EMAIL_RE retry a long run of [a-z0-9-] characters from every
# start position, so time grows with the square of the run length.
@pytest.mark.parametrize("text", [
    fill("a."),
    fill("a-"),
    fill("1"),
], ids=["dotted_labels", "hyphenated", "digit_run"])
def test_pathological_input_within_budget(text):
    assert elapsed(text) < BUDGET_SECONDS
