"""Rule-based scam / phishing detector.

Each check returns Flag objects with a category, severity weight (0-1),
a human-readable reason and the text snippet that triggered it.
The final score combines weights as 1 - prod(1 - w), so many weak signals
add up but a single strong one already scores high.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from urllib.parse import urlparse

DETECTOR_VERSION = "rules-1.5"

URL_RE = re.compile(r"""(?i)\b((?:https?://|www\.)[^\s<>"')]+|(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|click|link|ly|co|io|ru|tk|ml|ga|cf|gq|support|zip|mov)(?:/[^\s<>"')]*)?)""")
PHONE_RE = re.compile(r"(?<![\w@])(\+?\d[\d\-\s().]{7,}\d)(?![\w])")
EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly"}
RISKY_TLDS = {"xyz", "top", "click", "link", "tk", "ml", "ga", "cf", "gq", "zip", "mov",
              "support", "work", "loan", "icu", "buzz", "monster", "rest"}
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com",
             "proton.me", "protonmail.com", "mail.com", "gmx.com"}

# brand -> legitimate registrable domains
BRANDS = {
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "google": {"google.com", "gmail.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "irs": {"irs.gov"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
}

# "one ring" / premium-rate style prefixes (NANP Caribbean + premium)
CALLBACK_SCAM_PREFIXES = ("+1809", "+1829", "+1849", "+1284", "+1876", "+1473", "+1649", "+1900")

TEXT_RULES = [
    # (category, weight, reason, regex)
    ("urgency", 0.25, "Creates artificial urgency",
     r"\b(urgent(ly)?|immediately|act now|within \d+ (hours?|minutes?)|last warning|final notice|expires? (today|soon)|right away|asap|limited time)\b"),
    ("threat", 0.35, "Threatens account closure, arrest or legal action",
     r"\b(account (will be )?(suspended|closed|locked|terminated|disabled)|legal action|arrest(ed)?|warrant|lawsuit|deactivat(ed|ion)|unauthori[sz]ed (access|activity|login))\b"),
    ("credentials", 0.45, "Asks for sensitive credentials or personal data",
     r"\b(password|passcode|otp|one[- ]time (code|password)|verification code|pin number|\bpin\b|ssn|social security|card number|cvv|security code|bank details|routing number|seed phrase|recovery phrase)\b"),
    ("action", 0.25, "Pushes you to click, verify or confirm",
     r"\b(click (here|the link|below)|verify your (account|identity|details)|confirm your (account|identity|details|payment)|update your (payment|billing|account)|log ?in to (verify|confirm|secure))\b"),
    ("payment", 0.5, "Requests unusual payment (gift cards, crypto, wire)",
     r"\b(gift ?cards?|itunes card|google play card|steam card|bitcoin|btc|crypto(currency)?|usdt|western union|moneygram|wire transfer|bank transfer|zelle|cash ?app)\b"),
    ("prize", 0.4, "Prize, lottery or free-money lure",
     r"\b(you(('ve| have)? (won|been selected))|congratulations|lottery|jackpot|claim your (prize|reward|gift)|free (gift|iphone|money)|cash prize|inheritance|unclaimed (funds|package))\b"),
    ("impersonation", 0.2, "Claims to be an authority or company",
     r"\b(bank (security|fraud)( team| department)?|tax (office|authority)|customer (support|care)|security team|tech support|microsoft support|government|police|irs|social security administration|hr department|ceo)\b"),
    ("secrecy", 0.3, "Asks you to keep it secret or not tell anyone",
     r"\b(do not (tell|share|inform)|keep (this|it) (confidential|secret|private)|don'?t tell anyone)\b"),
    ("delivery", 0.25, "Unexpected delivery / customs fee notice",
     r"\b(package (is )?(on hold|held|undeliverable)|delivery (failed|attempt)|customs fee|redelivery|shipping fee|unpaid (postage|fee))\b"),
    ("romance_job", 0.3, "Too-good-to-be-true job or investment offer",
     r"\b(work from home|earn \$?\d+[\d,]* (per|a) (day|week|hour)|guaranteed returns?|double your (money|investment)|risk[- ]free|investment opportunity|no experience needed)\b"),
    ("call_script", 0.3, "Typical scam-call phrasing",
     r"\b(stay on the line|do not hang up|don'?t hang up|this is (the )?(irs|fbi|social security|microsoft|amazon|your bank)|your (social security number|ssn) (has been|is) (suspended|compromised|linked)|(computer|device|account) (has been|is) (infected|hacked|compromised)|remote access|install (anydesk|teamviewer|quicksupport)|press (1|one|9|nine) to|speak (to|with) an? (agent|officer|representative)|read (me|us) the (code|numbers))\b"),
    ("generic_greeting", 0.1, "Generic greeting instead of your name",
     r"\b(dear (customer|user|client|member|sir|madam|account holder|valued))\b"),
]


# Risky topics. These are content warnings: a mention is not proof of a scam, but
# these topics are common in scams and can harm people, so they are always shown.
# weight > 0 also raises the risk score; 0 means "warn only".
# (topic, weight, regex)
TOPIC_RULES = [
    ("gambling", 0.2,
     r"\b(casino|sportsbook|betting (tips?|sites?|odds)|online bet(s|ting)?|place (a|your) bets?|gambl(e|ing|er)s?|slot machines?|poker|roulette|blackjack|bookmaker|wager(s|ing)?|parlays?|fixed matches|sure (bets?|wins?)|bet365|1xbet)\b"),
    ("lending", 0.2,
     r"\b(payday loans?|instant loans?|quick loans?|easy loans?|bad credit loans?|loan sharks?|no credit check|guaranteed (loan )?approval|pre-?approved (loan|credit)|cash advance|money ?lenders?|advance fee|processing fee (for|to) (your )?loan|loan (without|no) (collateral|documents?)|need (quick |fast |extra |urgent )?cash|loans? up to \$?\d[\d,]*|(business|personal|fast|instant|quick|easy|cash|urgent) loans?)\b"),
    ("illegal", 0.25,   # illegal goods: a mention is low, selling language raises it
     r"\b(cocaine|heroin|meth(amphetamine)?|fentanyl|mdma|ecstasy pills?|cannabis|marijuana|weed|thc|delta-?8|buy (drugs|cocaine|heroin)|counterfeit|fake (ids?|passports?|documents?|licen[sc]es?|currency|money|diplomas?)|unlicensed (firearms?|guns?)|buy (a )?(gun|firearm|weapon)s?|ghost guns?)\b"),
    ("illegal", 0.5,    # crime services are serious on their own
     r"\b(stolen (cards?|credit cards?|data|accounts?|identities)|carding|cvv dumps?|dark ?web|hitman|money mules?|launder(ing)?|hacking services?|hack (your|an?) (ex|account|facebook|instagram|whatsapp)|ddos for hire)\b"),
    ("adult", 0.25,
     r"\b(xxx|porn(ography)?|nudes?|naked|onlyfans|sex ?cams?|escorts?|hook ?ups?|adult (content|dating|sites?)|sexting|explicit (photos?|videos?)|hot singles|horny)\b"),
    ("adult", 0.6,   # sextortion
     r"\b(i|we) (have|recorded|hacked|saw) .{0,50}\b(your|you) .{0,40}\b(nudes?|naked|intimate|webcam|private (video|photos?)|explicit)\b"),
    ("vapes", 0.25,
     r"\b(vap(e|es|ing|er|ers|orisers?)|e-?cigs?|e-?cigarettes?|juul|disposable vapes?|vape (pods?|juice|liquid)|e-?liquids?|kpods?|etomidate|pod ?systems?)\b"),
    ("substances", 0.1,
     r"\b(nicotine|tobacco|cigars?|cigarettes?|hookah|shisha|alcohol|vodka|whisk(e)?y|liquor|kratom)\b"),
    ("self_harm", 0.0,   # support, never scored as a scam
     r"\b(kill myself|suicid(e|al)|self[- ]?harm|end my life|want to die|cutting myself|hurt myself|don'?t want to live)\b"),
]

TOPIC_INFO = {
    "gambling": ("Gambling / betting",
                 "In Singapore only licensed operators may offer gambling, and taking part in unlicensed online gambling is an offence. Gambling messages are also used to lure people into scams, fake 'sure win' tips and addiction. Never pay for betting tips or 'guaranteed' winnings."),
    "lending": ("Money lending / loans",
                "In Singapore, licensed moneylenders may not advertise loans or solicit borrowers by SMS, calls or messaging apps such as WhatsApp and Telegram. An unsolicited loan offer is a red flag for an unlicensed moneylender or a loan scam. Never pay a fee before a loan is released."),
    "illegal": ("Possible illegal activity",
                "This mentions activity that may be illegal, such as drugs, stolen data, fake documents or money laundering. Taking part can bring legal trouble, and offers like this are frequently scams or traps."),
    "vapes": ("Vapes / e-cigarettes",
              "Vapes and e-cigarettes are banned in many places. In Singapore, buying, using, possessing, importing or selling them is illegal, with heavy penalties, and some vapes contain drugs such as etomidate. Do not buy from or reply to sellers."),
    "adult": ("Adult content",
              "Adult content is commonly used as bait for scams and blackmail (sextortion). Don't send photos or money. If someone threatens to share your images, stop replying, keep the evidence and report it."),
    "substances": ("Age-restricted products",
                   "Mentions tobacco, alcohol or nicotine. These are age-restricted, and unsolicited sales offers for them are often scams."),
    "self_harm": ("Self-harm / distress",
                  "This message mentions self-harm or suicide. If you or someone you know is struggling, you are not alone. In the US call or text 988, in the UK call Samaritans on 116 123, or contact your local emergency number or crisis line."),
}


# Promotional wording. Two or more distinct hits (or one plus shouting) with no strong scam
# signal classifies the message as "spam" instead of leaving it as low risk / suspicious.
PROMO_RULES = [
    r"\b(special|exclusive|limited|best|amazing|great|hot) (offer|deal|price|promo(tion)?)s?\b",
    r"\b\d{1,3}% (off|discount)\b",
    r"\b(discount|coupon|promo(tion(al)?)? code|voucher|flash sale|big sale|clearance|buy one get one|bogo)\b",
    r"\bfree (trial|shipping|delivery|quote|consultation|sample|estimate)\b",
    r"\b(low (interest )?rates?|lowest (price|rates?)|cheapest|affordable)\b",
    r"\b(apply|order|buy|shop|call|book|subscribe|sign up|register|enrol+) (now|today)\b",
    r"\bfast\s*(\||&|and|,)?\s*easy\b",
    r"\b(reply|text) stop\b|\bunsubscribe\b|\bopt[- ]out\b",
    r"\b(terms (and|&) conditions|t&cs?) apply\b",
    r"\bwhile (stocks?|supplies) last\b",
]
SALE_INTENT = (r"\b(looking for|contact (us|me)|whatsapp|telegram|wechat|dm (us|me)|pm me|deliver(y|s|ed)?|"
               r"shipping|bulk|wholesale|for sale|buy|selling|in stock|available|cash on delivery|cod|discreet|order)\b")
# a letter-digit-letter mix inside a word, such as L0CAL or fr33
OBFUSCATED_RE = re.compile(r"\b[A-Za-z]+[01345][A-Za-z]{2,}\b")


@dataclass
class Flag:
    category: str
    weight: float
    reason: str
    evidence: str

    def to_dict(self):
        return asdict(self)


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _normalize_leet(s: str) -> str:
    return s.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s"}))


def analyze_url(raw: str) -> list[Flag]:
    flags: list[Flag] = []
    url = raw if re.match(r"(?i)https?://", raw) else "http://" + raw
    try:
        p = urlparse(url)
    except ValueError:
        return [Flag("link", 0.3, "Malformed URL", raw)]
    host = (p.hostname or "").lower()
    if not host:
        return flags
    reg = _registrable(host)
    tld = host.rsplit(".", 1)[-1]

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        flags.append(Flag("link", 0.6, "Link points to a raw IP address", raw))
    if host in SHORTENERS or reg in SHORTENERS:
        flags.append(Flag("link", 0.3, "Shortened link hides the real destination", raw))
    if "xn--" in host:
        flags.append(Flag("link", 0.5, "Punycode domain (possible lookalike characters)", raw))
    if "@" in (p.netloc or ""):
        flags.append(Flag("link", 0.5, "URL contains '@' to disguise the real host", raw))
    if tld in RISKY_TLDS:
        flags.append(Flag("link", 0.3, f"Uses a high-abuse top-level domain (.{tld})", raw))
    if host.count(".") >= 4:
        flags.append(Flag("link", 0.25, "Excessive subdomains", raw))
    if host.count("-") >= 2:
        flags.append(Flag("link", 0.2, "Many hyphens in domain", raw))
    if url.lower().startswith("http://") and raw.lower().startswith("http://"):
        flags.append(Flag("link", 0.1, "Link is not encrypted (http)", raw))

    # brand impersonation
    label_text = _normalize_leet(host)
    for brand, legit in BRANDS.items():
        if reg in legit:
            continue
        if brand in label_text.replace("-", "").replace(".", ""):
            flags.append(Flag("link", 0.6, f"Domain imitates '{brand}' but isn't an official {brand} domain", raw))
            break
        main = _normalize_leet(reg.split(".")[0])
        if len(brand) >= 5 and _levenshtein(main, brand) <= 1:
            flags.append(Flag("link", 0.6, f"Domain looks like a misspelling of '{brand}'", raw))
            break
    return flags


def analyze_phone(number: str, label: str = "Caller ID") -> list[Flag]:
    flags: list[Flag] = []
    raw = number.strip()
    low = raw.lower()
    if low in {"", "unknown", "private", "blocked", "anonymous", "no caller id", "withheld", "unavailable"}:
        return [Flag("caller_id", 0.35, f"{label} is hidden or unknown", raw or "(none)")]
    digits = re.sub(r"[^\d+]", "", raw)
    plain = digits.lstrip("+")
    if re.fullmatch(r"\d{3,6}", plain):
        flags.append(Flag("caller_id", 0.2, "Short-code sender (often used for bulk spam)", raw))
    if any(digits.startswith(p) for p in CALLBACK_SCAM_PREFIXES):
        flags.append(Flag("caller_id", 0.45, "Prefix commonly tied to 'one-ring' / callback premium-rate scams", raw))
    if len(set(plain)) <= 2 and len(plain) >= 7:
        flags.append(Flag("caller_id", 0.3, "Number looks fake (repeating digits)", raw))
    if not digits.startswith("+") and len(plain) > 11:
        flags.append(Flag("caller_id", 0.15, "Unusually long number", raw))
    if re.match(r"^\+?(234|233|91|92|880|63|44870|44909|1900)", digits) and not flags:
        flags.append(Flag("caller_id", 0.1, "Number from a region often used in scam call campaigns", raw))
    return flags


def analyze_email_sender(sender: str, body_brands: set[str]) -> list[Flag]:
    flags: list[Flag] = []
    m = EMAIL_RE.search(sender)
    if not m:
        return flags
    domain = m.group(1).lower()
    reg = _registrable(domain)
    display = sender.split("<")[0].lower() if "<" in sender else ""
    claimed = {b for b in BRANDS if b in display}
    # a brand named only in the body counts when the sender is a free mailbox
    # or a lookalike domain; a neutral company domain is not flagged for it
    if reg in FREE_MAIL or any(f.weight >= 0.5 for f in analyze_url(domain)):
        claimed |= body_brands
    for brand in claimed:
        if reg not in BRANDS[brand]:
            where = "free email provider" if reg in FREE_MAIL else f"'{reg}'"
            flags.append(Flag("sender", 0.55, f"Claims to be {brand} but sent from {where}", sender))
            break
    else:
        flags.extend(Flag("sender", f.weight, f.reason, sender) for f in analyze_url(domain) if f.weight >= 0.3)
    return flags


def combine(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1 - w
    return 1 - p


def analyze(text: str = "", sender: str = "", subject: str = "", channel: str = "message") -> dict:
    full = f"{subject}\n{text}".strip()
    flags: list[Flag] = []

    # text patterns
    for cat, w, reason, pat in TEXT_RULES:
        m = re.search(pat, full, re.I)
        if m:
            flags.append(Flag(cat, w, reason, m.group(0)))

    # shouting / punctuation
    letters = [c for c in full if c.isalpha()]
    if len(letters) > 20 and sum(c.isupper() for c in letters) / len(letters) > 0.5:
        flags.append(Flag("style", 0.15, "Excessive capital letters", "ALL CAPS"))
    if re.search(r"[!?]{3,}", full):
        flags.append(Flag("style", 0.1, "Excessive punctuation", "!!!"))

    # URLs
    urls = []
    no_emails = EMAIL_RE.sub(lambda m: " " * len(m.group(0)), full)
    for m in URL_RE.finditer(no_emails):
        urls.append(m.group(1).rstrip(".,;"))
    urls = list(dict.fromkeys(urls))
    for u in urls:
        flags.extend(analyze_url(u))

    # phone numbers in body ("call us at ...")
    body_phones = [m.group(1) for m in PHONE_RE.finditer(text) if len(re.sub(r"\D", "", m.group(1))) >= 8]
    if body_phones and re.search(r"\b(call|text|whatsapp|contact|dial)\b", full, re.I) and any(
            f.category in {"threat", "urgency", "credentials", "impersonation"} for f in flags):
        flags.append(Flag("callback", 0.25, "Urges you to call/text a number in an alarming message", body_phones[0]))

    # sender
    sender = sender.strip()
    if sender:
        if "@" in sender:
            brands = {b for b in BRANDS if re.search(rf"\b{b}\b", full, re.I)}
            flags.extend(analyze_email_sender(sender, brands))
        else:
            flags.extend(analyze_phone(sender))

    # obfuscated spelling (digits swapped for letters), ignoring links and emails
    plain = URL_RE.sub(" ", no_emails)
    m = OBFUSCATED_RE.search(plain)
    if m:
        flags.append(Flag("obfuscation", 0.2, "Digits used in place of letters to dodge spam filters", m.group(0)))

    # promotional wording
    promo_hits = [m.group(0) for pat in PROMO_RULES if (m := re.search(pat, full, re.I))]
    shouting = any(f.category == "style" for f in flags)
    if promo_hits:
        flags.append(Flag("promo", 0.15, "Promotional / marketing wording", promo_hits[0]))

    # risky topics -> content warnings (+ score for most)
    topic_hits: dict[str, tuple[float, str]] = {}
    for topic, w, pat in TOPIC_RULES:
        m = re.search(pat, full, re.I)
        if m and w >= topic_hits.get(topic, (-1, ""))[0]:
            topic_hits[topic] = (w, m.group(0))
    warnings = []
    for topic, (w, ev) in topic_hits.items():
        title, msg = TOPIC_INFO[topic]
        warnings.append({"topic": topic, "title": title, "message": msg, "evidence": ev,
                         "raises_score": w > 0})
        if w > 0:
            flags.append(Flag("risky_topic", w, f"Mentions: {title.lower()}", ev))

    # promotional / sales wording on top of a risky topic scores higher than a plain mention
    promo_like = re.search(SALE_INTENT, full, re.I) or (promo_hits and promo_hits[0])
    if promo_like and topic_hits.keys() & {"gambling", "lending", "adult", "substances"}:
        ev = promo_like if isinstance(promo_like, str) else promo_like.group(0)
        flags.append(Flag("topic_promotion", 0.2, "Promotes or sells a risky product or service", ev))

    # offering / soliciting banned or illegal goods is treated as more serious than a mention
    if topic_hits.keys() & {"illegal", "vapes"} and re.search(SALE_INTENT, full, re.I):
        flags.append(Flag("illegal_sale", 0.6, "Offers or seeks to sell illegal or banned goods",
                          re.search(SALE_INTENT, full, re.I).group(0)))

    score = round(combine([f.weight for f in flags]) * 100)
    label = "likely_scam" if score >= 65 else "suspicious" if score >= 35 else "low_risk"
    scam_signals = {"credentials", "threat", "payment", "link", "sender", "callback", "prize",
                    "delivery", "caller_id", "impersonation", "action"}
    cats_now = {f.category for f in flags}
    if "illegal_sale" in cats_now and not (scam_signals & cats_now):
        label = "harmful"      # illegal / banned goods, not a classic scam
    elif label != "likely_scam" and (len(promo_hits) >= 2 or (promo_hits and shouting)):
        label = "spam"         # promotional but not clearly a scam
    flags.sort(key=lambda f: f.weight, reverse=True)
    return {
        "score": score,
        "label": label,
        "flags": [f.to_dict() for f in flags],
        "urls": urls,
        "phones": body_phones,
        "warnings": warnings,
        "topics": sorted(topic_hits),
        "promo_hits": promo_hits,
        "advice": _advice(label, flags, sorted(topic_hits)),
    }


def _advice(label: str, flags: list[Flag], topics: list[str] | None = None) -> list[str]:
    cats = {f.category for f in flags}
    tips = []
    if label == "low_risk" and not flags:
        return ["No obvious red flags, but stay cautious with unexpected requests."]
    if "link" in cats:
        tips.append("Do not click the links. Type the company's official address into your browser instead.")
    if "credentials" in cats:
        tips.append("Never share passwords, OTPs, PINs or card details by message or phone.")
    if "payment" in cats:
        tips.append("Legitimate organisations don't ask for gift cards, crypto or wire transfers.")
    if cats & {"caller_id", "callback", "sender"}:
        tips.append("Don't call back numbers given in the message. Use the official number on the company's website or your card.")
    topics = topics or []
    if "lending" in topics:
        tips.append("Singapore: licensed moneylenders can't solicit loans by SMS, calls or messaging apps. Check the Ministry of Law's list of licensed moneylenders, never pay fees upfront, and report unlicensed moneylending to the Singapore Police Force.")
    if "gambling" in topics:
        tips.append("Singapore: only licensed operators may offer gambling. Joining unlicensed online gambling sites is an offence.")
    if "risky_topic" in cats:
        tips.append("Treat offers involving gambling, loans, adult content or illegal activity with extra caution. Never pay fees up front or send personal photos.")
    if label == "harmful":
        tips.append("Don't reply, buy or share this. Selling or buying banned items such as vapes or drugs is illegal in many places, including Singapore, and offers like this can be traps or lead to prosecution.")
        tips.append("Report it to your local authority (in Singapore, the Health Sciences Authority for vapes, or the police).")
        return tips
    if label == "spam":
        tips.append("This looks like promotional spam. If you didn't ask for it, don't click or reply, and check any company is genuinely licensed before sharing details. Block the sender and delete it.")
        return tips
    if "obfuscation" in cats:
        tips.append("Odd spellings like L0CAL are used to slip past spam filters. Honest businesses rarely write this way.")
    if label != "low_risk":
        tips.append("Report it (e.g. forward to your provider's spam line or reportphishing@apwg.org) and delete it.")
    return tips
