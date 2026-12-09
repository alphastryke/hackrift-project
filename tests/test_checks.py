"""Tests for the URL, phone and email-sender checks in app/detector.py."""
import pytest

from app.detector import _registrable, analyze_email_sender, analyze_phone, analyze_url


def reasons(flags):
    return " | ".join(f.reason for f in flags)


# ---------------------------------------------------------------------------
# _registrable
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("host, expected", [
    ("example.com", "example.com"),
    ("www.paypal.com", "paypal.com"),
    ("a.b.example.com", "example.com"),
    ("www.amazon.co.uk", "amazon.co.uk"),
    ("news.bbc.co.uk", "bbc.co.uk"),
    ("shop.example.com.au", "example.com.au"),
    ("WWW.Example.COM.", "example.com"),
])
def test_registrable(host, expected):
    assert _registrable(host) == expected


# ---------------------------------------------------------------------------
# analyze_url
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("url, reason", [
    ("http://192.168.1.10/login", "raw IP address"),
    ("bit.ly/abc", "Shortened link"),
    ("xn--pypal-4ve.com", "Punycode"),
    ("http://paypal.com@evil.com/", "contains '@'"),
    ("win.xyz", "high-abuse top-level domain (.xyz)"),
    ("a.b.c.d.example.com", "Excessive subdomains"),
    ("my-free-gift.com", "Many hyphens"),
    ("http://example.com", "not encrypted"),
    ("paypal-secure-login.com", "imitates 'paypal'"),
    ("paypa1.com", "imitates 'paypal'"),
    ("amaz0n-verify.xyz", "imitates 'amazon'"),
    ("usps-redeliver.top", "imitates 'usps'"),
    ("paypal.com.evil.xyz", "imitates 'paypal'"),
    ("amazom.com", "misspelling of 'amazon'"),
    # brand as a whole token, the start of a token, or (long brands) anywhere
    ("ups.track-parcel.info", "imitates 'ups'"),
    ("irs-refund.xyz", "imitates 'irs'"),
    ("dhl-express.click", "imitates 'dhl'"),
    ("applesupport.com", "imitates 'apple'"),
    ("app1e-id.com", "imitates 'apple'"),
    ("pay-pal.com", "imitates 'paypal'"),
    ("mypaypal-login.com", "imitates 'paypal'"),
    ("mail.google.com.evil.top", "imitates 'google'"),
])
def test_url_flagged(url, reason):
    assert reason in reasons(analyze_url(url))


@pytest.mark.parametrize("url", [
    "https://example.com",
    "https://www.paypal.com/signin",
    "support.apple.com",
    "www.amazon.co.uk",
    "news.bbc.co.uk",
    "https://drive.google.com/file/d/1",
])
def test_url_clean(url):
    assert analyze_url(url) == []


def test_malformed_url():
    assert reasons(analyze_url("http://[::1")) == "Malformed URL"


@pytest.mark.parametrize("url", ["http://", "https://", "http:///path"])
def test_url_without_host(url):
    assert analyze_url(url) == []


def test_brand_on_its_own_domain_not_flagged():
    assert "imitates" not in reasons(analyze_url("https://www.netflix.com"))


# A brand inside an unrelated word is not impersonation, and no listed brand's own
# domain is checked against the other brands (groups.google.com contains "ups").
@pytest.mark.parametrize("url", [
    "groups.google.com",
    "groups.io",
    "pineapple.com",
    "firstbank.com",
    "virsa.com",
    "cups-and-saucers.com",
    "startups.sg",
])
def test_brand_inside_another_word_not_flagged(url):
    found = reasons(analyze_url(url))
    assert "imitates" not in found and "misspelling" not in found


# ---------------------------------------------------------------------------
# analyze_phone
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("number, reason", [
    ("", "hidden or unknown"),
    ("Unknown", "hidden or unknown"),
    ("private", "hidden or unknown"),
    ("72345", "Short-code"),
    ("+1 809 555 0101", "one-ring"),
    ("777-7777777", "repeating digits"),
    ("123456789012", "Unusually long"),
    ("+234 803 555 0101", "region often used"),
])
def test_phone_flagged(number, reason):
    assert reason in reasons(analyze_phone(number))


@pytest.mark.parametrize("number", ["+65 9123 4567", "91234567", "+65 6123 4567", "8123-4567"])
def test_phone_clean(number):
    assert analyze_phone(number) == []


@pytest.mark.parametrize("number", ["+1 415 555 0142", "+44 20 7946 0958", "+852 9793 0452"])
def test_overseas_number_flagged(number):
    # The app is set up for Singapore: any non +65 number is flagged as overseas, and nothing else.
    assert reasons(analyze_phone(number)) == "Overseas number (not a Singapore +65 number)"


def test_phone_label_used_in_reason():
    assert "Sender is hidden" in reasons(analyze_phone("", label="Sender"))


# ---------------------------------------------------------------------------
# analyze_email_sender
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("sender, body_brands, reason", [
    ("PayPal Support <paypal.help@gmail.com>", set(), "Claims to be paypal but sent from free email provider"),
    ("help@gmail.com", {"paypal"}, "Claims to be paypal but sent from free email provider"),
    ("alerts@paypa1-secure.com", set(), "imitates 'paypal'"),
    ("PayPal-Billing <billing@outlook.com>", set(), "Claims to be paypal"),
    ("PayPalService <x@yahoo.com>", set(), "Claims to be paypal"),
    ("UPS Delivery <track@gmail.com>", set(), "Claims to be ups"),
])
def test_email_sender_flagged(sender, body_brands, reason):
    assert reason in reasons(analyze_email_sender(sender, body_brands))


@pytest.mark.parametrize("sender, body_brands", [
    ("PayPal <service@paypal.com>", set()),
    ("friend@gmail.com", set()),
    # a brand named only in the body is ignored for a neutral company domain
    ("billing@acme-corp.com", {"paypal"}),
    ("not an email address", {"paypal"}),
    # brand names inside other words in the display name
    ("Support Groups <help@gmail.com>", set()),
    ("Mary Pineapple <mary@outlook.com>", set()),
    ("Cups and Saucers <shop@gmail.com>", set()),
])
def test_email_sender_clean(sender, body_brands):
    assert analyze_email_sender(sender, body_brands) == []
