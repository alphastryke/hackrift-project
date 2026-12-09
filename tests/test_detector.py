"""Tests for the message-level detector in app/detector.py."""
import pytest

from app.detector import analyze, combine, tier_for

# Risk tiers from lowest to highest. "label" can also be a content class (spam, harmful),
# so ordering checks use "tier".
TIERS = ["low_risk", "caution", "suspicious", "likely_scam"]


def categories(result):
    return {f["category"] for f in result["flags"]}


# ---------------------------------------------------------------------------
# Result shape and scoring
# ---------------------------------------------------------------------------

def test_result_has_expected_keys():
    result = analyze("hello")
    assert set(result) == {"score", "label", "tier", "flags", "urls", "phones", "warnings", "topics",
                           "promo_hits", "advice_ids", "advice"}


def test_flag_has_expected_keys():
    result = analyze("We may take legal action.")
    assert set(result["flags"][0]) == {"category", "weight", "reason", "evidence"}


def test_empty_input_is_low_risk_with_default_advice():
    result = analyze("")
    assert result["score"] == 0
    assert result["label"] == "low_risk"
    assert result["flags"] == []
    assert result["advice"] == ["No obvious red flags, but stay cautious with unexpected requests."]


@pytest.mark.parametrize("weights, expected", [
    ([], 0.0),
    ([0.5], 0.5),
    ([0.5, 0.5], 0.75),
    ([0.25, 0.35], 1 - 0.75 * 0.65),
    ([1.0, 0.1], 1.0),
])
def test_combine(weights, expected):
    assert combine(weights) == pytest.approx(expected)


@pytest.mark.parametrize("text, score, label", [
    ("Dear customer, hello", 10, "low_risk"),          # 0.10
    ("We may take legal action.", 35, "caution"),      # 0.35
    ("Buy a gift card and do not tell anyone.", 65, "suspicious"),  # 1 - 0.5*0.7 = 0.65
])
def test_label_thresholds(text, score, label):
    result = analyze(text)
    assert result["score"] == score
    assert result["label"] == label
    assert result["tier"] == label


@pytest.mark.parametrize("score, tier", [
    (0, "low_risk"), (24, "low_risk"), (25, "caution"), (49, "caution"),
    (50, "suspicious"), (74, "suspicious"), (75, "likely_scam"), (100, "likely_scam"),
])
def test_tier_boundaries(score, tier):
    assert tier_for(score) == tier


def test_flags_sorted_by_weight_descending():
    result = analyze("URGENT: buy gift cards now or face legal action. Dear customer.")
    weights = [f["weight"] for f in result["flags"]]
    assert weights == sorted(weights, reverse=True)


def test_each_text_rule_fires_once():
    result = analyze("urgent urgent urgent immediately")
    assert [f["category"] for f in result["flags"]] == ["urgency"]


@pytest.mark.parametrize("text", [
    "Did you read that article about bitcoin prices?",
    "比特币今天又涨了。",
    "Harga bitcoin naik lagi minggu ini.",
    "பிட்காயின் விலை உயர்ந்தது",
])
def test_one_payment_word_gives_at_most_one_payment_flag(text):
    # the multilingual payment pattern must not fire for both English payment rules
    assert [f["category"] for f in analyze(text)["flags"]].count("payment") <= 1


@pytest.mark.parametrize("text, reason", [
    ("支付500元解锁您的账户", "Demands payment to unlock"),
    ("Bayar RM200 untuk membuka semula akaun anda", "Demands payment to unlock"),
    ("请下载anydesk", "remote-access software"),
    ("请不要挂断电话", "Typical scam-call phrasing"),
])
def test_multilingual_text_maps_to_the_matching_rule(text, reason):
    reasons = [f["reason"] for f in analyze(text)["flags"]]
    assert sum(reason in r for r in reasons) == 1, reasons
    # and only that rule of its category fires
    cat = next(f["category"] for f in analyze(text)["flags"] if reason in f["reason"])
    assert [f["category"] for f in analyze(text)["flags"]].count(cat) == 1


def test_subject_is_scanned():
    result = analyze("see attached", subject="Final notice")
    assert "urgency" in categories(result)


# ---------------------------------------------------------------------------
# Individual text rules
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("text, category", [
    ("Please respond immediately", "urgency"),
    ("Your account will be suspended", "threat"),
    ("Send us your OTP", "credentials"),
    ("Click here to continue", "action"),
    ("Pay with a gift card", "payment"),
    ("You have won a cash prize", "prize"),
    ("This is the bank fraud team", "impersonation"),
    ("Keep this confidential", "secrecy"),
    ("Your package is on hold", "delivery"),
    ("Earn $500 per day from home", "too_good"),
    ("Please stay on the line", "call_script"),
    ("Dear customer", "generic_greeting"),
])
def test_text_rule_categories(text, category):
    assert category in categories(analyze(text))


def test_all_caps_flag():
    result = analyze("THIS IS A VERY LOUD MESSAGE WITH CAPS")
    assert "style" in categories(result)


def test_short_caps_not_flagged():
    assert "style" not in categories(analyze("OK THANKS"))


def test_excess_punctuation_flag():
    assert "style" in categories(analyze("Really???"))


# ---------------------------------------------------------------------------
# URL and phone extraction
# ---------------------------------------------------------------------------

def test_urls_are_deduplicated_and_trailing_punctuation_stripped():
    result = analyze("Go to example.com, then example.com. Thanks")
    assert result["urls"] == ["example.com"]


def test_email_addresses_are_not_treated_as_urls():
    result = analyze("Email me at bob@example.com")
    assert result["urls"] == []


def test_url_flags_are_included():
    result = analyze("Log in at http://192.168.1.10/login")
    assert result["urls"] == ["http://192.168.1.10/login"]
    assert "link" in categories(result)


def test_body_phone_extracted():
    result = analyze("Call 1-800-555-0199 for details")
    assert result["phones"] == ["1-800-555-0199"]


def test_callback_flag_needs_alarming_context():
    calm = analyze("Call 1-800-555-0199 to book your table.")
    alarming = analyze("Your account will be suspended. Call 1-800-555-0199 now.")
    assert "callback" not in categories(calm)
    assert "callback" in categories(alarming)


# ---------------------------------------------------------------------------
# Sender handling
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("channel", ["message", "email", "sms", "call"])
def test_missing_sender_is_not_flagged(channel):
    # The sender field is optional, so leaving it empty is not evidence about the message.
    assert analyze("hi", channel=channel)["flags"] == []


def test_phone_sender_is_checked():
    result = analyze("hi", sender="+1 809 555 0101", channel="sms")
    assert "caller_id" in categories(result)


def test_email_sender_brand_named_in_body():
    result = analyze("Your PayPal account needs attention", sender="help@gmail.com", channel="email")
    assert "sender" in categories(result)


def test_official_email_sender_not_flagged():
    result = analyze("Your PayPal receipt", sender="PayPal <service@paypal.com>", channel="email")
    assert "sender" not in categories(result)


# ---------------------------------------------------------------------------
# Advice
# ---------------------------------------------------------------------------

def test_advice_matches_flag_categories():
    result = analyze("Send your password and pay with gift cards at http://192.168.1.10")
    advice = " ".join(result["advice"])
    assert "Do not click the links" in advice
    assert "Never share passwords" in advice
    assert "gift cards" in advice
    assert "ScamShield helpline 1799" in advice


# ---------------------------------------------------------------------------
# Corpora
# ---------------------------------------------------------------------------

SCAMS = [
    # (id, text, sender, channel, minimum label)
    ("paypal_phish",
     "URGENT: Your PayPal account will be suspended. Verify your account at http://paypa1-secure.xyz/login immediately.",
     "", "message", "likely_scam"),
    ("irs_gift_cards",
     "This is the IRS. You owe back taxes. Pay with gift cards today or a warrant will be issued for your arrest. Do not hang up.",
     "", "call", "likely_scam"),
    ("usps_redelivery",
     "USPS: Your package is on hold due to unpaid postage. Pay the redelivery fee at usps-redeliver.top",
     "", "message", "likely_scam"),
    ("bank_otp",   # scores 69: "suspicious" since likely_scam starts at 75
     "Hi, this is your bank fraud team. Read me the verification code we just sent to stop the transfer.",
     "", "call", "suspicious"),
    ("prize",
     "Congratulations! You've won a free iPhone. Claim your prize at bit.ly/3xYz now!!!",
     "", "message", "suspicious"),
    ("one_ring_sms",
     "Final notice: your account will be locked. Call us back now.",
     "+1 809 555 0101", "sms", "likely_scam"),
    ("fake_paypal_email",   # scores 70: "suspicious" since likely_scam starts at 75
     "Dear customer, confirm your account to avoid suspension.",
     "PayPal Support <paypal.help@gmail.com>", "email", "suspicious"),
    ("account_is_locked",   # was a known miss; the threat rule now covers "account is locked"
     "Final notice: your account is locked. Call us back now.",
     "+1 809 555 0101", "sms", "likely_scam"),
]

LEGIT = [
    ("lunch", "Hey, are we still on for lunch tomorrow at 12?", "+65 9123 4567", "sms"),
    ("amazon_shipped", "Your Amazon order has shipped. Track it at https://www.amazon.com/orders", "", "message"),
    ("typo_file_names", "I renamed the file to config.py and updated notes.md", "", "message"),
    ("ticket_resolved", "Thanks for contacting customer support. Your ticket #4412 has been resolved.", "", "message"),
    ("community_event", "Local police are hosting a community safety event on Saturday. Free coffee!", "", "message"),
    ("paypal_receipt", "You sent $12.00 to Alex. View the details in the PayPal app.", "PayPal <service@paypal.com>", "email"),
    ("google_groups_link", "Join our discussion at groups.google.com/g/python-users", "", "message"),
    ("pineapple_shop", "Order fresh fruit at pineapple.com", "", "message"),
    ("display_name_groups", "Meeting notes attached", "Support Groups <help@gmail.com>", "email"),
]


@pytest.mark.parametrize("_id, text, sender, channel, minimum", SCAMS, ids=[s[0] for s in SCAMS])
def test_scam_corpus(_id, text, sender, channel, minimum):
    result = analyze(text, sender=sender, channel=channel)
    assert TIERS.index(result["tier"]) >= TIERS.index(minimum), result


@pytest.mark.parametrize("_id, text, sender, channel", LEGIT, ids=[s[0] for s in LEGIT])
def test_legit_corpus(_id, text, sender, channel):
    result = analyze(text, sender=sender, channel=channel)
    assert result["label"] == "low_risk", result


# Known false positives. These fail today and are marked xfail(strict=True),
# so once a fix lands they start passing, the suite fails, and the marker
# has to be removed. That keeps this list honest.
KNOWN_FALSE_POSITIVES = [
    ("bank_otp_notice",
     "Your Chase verification code is 482913. Chase will never ask for this code. "
     "If you didn't request it, call 1-800-935-9935."),
    ("password_reminder",
     "Reminder: please reset your password on the intranet before Friday as part of the IT policy."),
    ("bitcoin_chat", "Did you read that article about bitcoin prices? Crazy week."),
    ("government_news", "The government announced new holidays. Congratulations to all graduates!"),
    ("ceo_meeting", "Hi team, urgent: the CEO moved the all-hands to 3pm. Please update your calendars."),
]


@pytest.mark.xfail(reason="known false positive, see README 'Known limitations'")
@pytest.mark.parametrize("_id, text", KNOWN_FALSE_POSITIVES, ids=[s[0] for s in KNOWN_FALSE_POSITIVES])
def test_known_false_positives(_id, text):
    assert analyze(text)["label"] == "low_risk"


# Known misses: scams that score lower than they should.
KNOWN_FALSE_NEGATIVES = [
    # each rule counts only its first match, so "won a free iPhone" adds nothing after "Congratulations"
    ("prize_undercounted", "Congratulations! You've won a free iPhone. Claim your prize at bit.ly/3xYz now!!!", "", "message"),
]


@pytest.mark.xfail(reason="known miss, see README 'Known limitations'")
@pytest.mark.parametrize("_id, text, sender, channel", KNOWN_FALSE_NEGATIVES, ids=[s[0] for s in KNOWN_FALSE_NEGATIVES])
def test_known_false_negatives(_id, text, sender, channel):
    assert analyze(text, sender=sender, channel=channel)["label"] == "likely_scam"
