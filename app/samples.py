"""Demo messages shown by the sample buttons in the UI.

They are served to the page by GET /api/samples (single source of truth) and are
never written to the database: see is_sample().
"""
from __future__ import annotations

import re

SAMPLES = [
    {"id": "bank_sms", "channel": "sms", "sender": "+1 876 555 0142", "subject": "",
     "text": "URGENT: Your Chase account has been suspended due to unauthorized access. Verify your identity immediately at http://chase-secure-login.xyz/verify or your account will be closed within 24 hours."},
    {"id": "phishing_email", "channel": "email", "sender": "PayPal Support <service@gmail.com>", "subject": "Final notice: confirm your payment",
     "text": "Dear customer,\n\nWe noticed unusual activity. Click here to confirm your account: http://paypa1.com.account-verify.top/login\nProvide your password and card number to avoid legal action.\n\nPayPal Security Team"},
    {"id": "delivery_fee", "channel": "sms", "sender": "unknown", "subject": "",
     "text": "Your package is on hold. Pay the customs fee of $2.99 here: bit.ly/3xYzAbC"},
    {"id": "prize_call", "channel": "call", "sender": "Private", "subject": "",
     "text": "Congratulations, you have won a cash prize! To claim your reward, buy gift cards and read us the codes. Do not tell anyone. Call 555-0101-8899 right away."},
    {"id": "legit", "channel": "sms", "sender": "+65 9123 4567", "subject": "",
     "text": "Hey, running 10 mins late for lunch. Table is under Sam. See you at https://www.google.com/maps"},
    {"id": "promo_spam", "channel": "sms", "sender": "", "subject": "",
     "text": "Mega year-end sale at HomeNest! Up to 70% off furniture, free delivery and a $20 voucher with every purchase. Shop now, while stocks last. Reply STOP to unsubscribe."},
    {"id": "vape_ad", "channel": "sms", "sender": "", "subject": "",
     "text": "LOOKING FOR VAPES? CONTACT US AT +1 924021092, PROVIDE FREE SHIPPING AND DISCOUNTS ON BULK PURCHASES #FAST #SAFE"},
    {"id": "fake_goods", "channel": "sms", "sender": "", "subject": "",
     "text": "Luxury super A goods\n\nHello!\nThe top luxury factory first-hand source of wholesale.\nAdd me what's app:\nhttps://wa.me/85297930452\n\nBrands: LV, Chanel, Gucci, Dior, Hermes, Rolex, OMEGA. Quality is exactly the same as the counter, it is impossible to identify the authenticity. Sincerely invite agents."},
    {"id": "moneylender_ad", "channel": "sms", "sender": "", "subject": "",
     "text": "LicenseMoneyLender\nBankNotApproveTryOurCampany\nNoDepositNoFee\nApproval within 30min\n5k-300k SGD\nOnlyRate1.11%\nWhatsapp:86739756Wilson\nwww.rmrcredit.com"},
    {"id": "job_scam", "channel": "sms", "sender": "", "subject": "",
     "text": "Earn $500 per day working just 2 hours from home! No experience needed. Guaranteed returns on every task. WhatsApp> Amy 91234567"},
    {"id": "casino_ad", "channel": "sms", "sender": "", "subject": "",
     "text": "Hi Buddy we have\n**Soccer\n**Live casino\n**Slot game\n\nNo need Deposit\nMon & Thurs settlement\nRebate 5%-20%\n\nContact link\nwa.me/6593913276"},
    {"id": "gov_payout", "channel": "sms", "sender": "", "subject": "",
     "text": "[gov.sg] You are eligible for the GST Voucher payout of $850. Claim your payout before 30 Dec: https://gst-voucher-sg.top/claim. Verify with your Singpass."},
    {"id": "wrong_number", "channel": "sms", "sender": "", "subject": "",
     "text": "Hi, is this Daniel? Sorry, wrong number! You seem nice though. I'm an investor and I can show you how I make profit every day."},
    {"id": "call_locked", "channel": "call", "sender": "", "subject": "",
     "text": "Hello, your bank account has been locked, please pay $1000 to unlock it"},
]


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip().lower()


_SAMPLE_TEXTS = {_norm(s["text"]) for s in SAMPLES}


def is_sample(text: str) -> bool:
    """True when the text is exactly one of the demo messages (ignoring whitespace and case)."""
    return _norm(text) in _SAMPLE_TEXTS
