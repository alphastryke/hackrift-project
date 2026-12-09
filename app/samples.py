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
    {"id": "loan_spam", "channel": "sms", "sender": "", "subject": "",
     "text": "NEED CASH? SPECIAL OFFER!\nLOANS UP TO $300,000\nBUSINESS & PERSONAL LOANS\nFAST | EASY | LOW RATES\n100% L0CAL Company\nWS:https://hellosg.app/kaydencredithelp"},
    {"id": "vape_ad", "channel": "sms", "sender": "", "subject": "",
     "text": "LOOKING FOR VAPES? CONTACT US AT +1 924021092, PROVIDE FREE SHIPPING AND DISCOUNTS ON BULK PURCHASES #FAST #SAFE"},
    {"id": "gambling_ad", "channel": "sms", "sender": "", "subject": "",
     "text": "SG SEVEN BET \n\nOnline Live Casino, Online Sports Book, Horse Racing Account (CASH/CREDITS)\n\nContact Tommy @ WHATAPP\nwasap.my/6582818137"},
    {"id": "fake_goods", "channel": "sms", "sender": "", "subject": "",
     "text": "Luxury super A goods\n\nHello!\nThe top luxury factory first-hand source of wholesale.\nAdd me what's app:\nhttps://wa.me/85297930452\n\nBrands: LV, Chanel, Gucci, Dior, Hermes, Rolex, OMEGA. Quality is exactly the same as the counter, it is impossible to identify the authenticity. Sincerely invite agents."},
    {"id": "moneylender_ad", "channel": "sms", "sender": "", "subject": "",
     "text": "LicenseMoneyLender\nBankNotApproveTryOurCampany\nNoDepositNoFee\nApproval within 30min\n5k-300k SGD\nOnlyRate1.11%\nWhatsapp:86739756Wilson\nwww.rmrcredit.com"},
    {"id": "job_scam", "channel": "sms", "sender": "", "subject": "",
     "text": "Earn $500 per day working just 2 hours from home! No experience needed. Guaranteed returns on every task. WhatsApp> Amy 91234567"},
    {"id": "casino_ad", "channel": "sms", "sender": "", "subject": "",
     "text": "Hi Buddy we have\n**Soccer\n**Live casino\n**Slot game\n\nNo need Deposit\nMon & Thurs settlement\nRebate 5%-20%\n\nContact link\nwa.me/6593913276"},
    {"id": "instalment_ad", "channel": "sms", "sender": "", "subject": "",
     "text": "Inst@llments Pl@n Offer In Spore\n*3K 275X 12Mth\n*5K 460X12 Mth\n*20K 920X24Mth\n*50K 1530X36Mth\nWhatsapp@81991360 Darren \nWelcome for Enquiries"},
    {"id": "gov_payout", "channel": "sms", "sender": "", "subject": "",
     "text": "[gov.sg] You are eligible for the GST Voucher payout of $850. Claim your payout before 30 Dec: https://gst-voucher-sg.top/claim. Verify with your Singpass."},
    {"id": "wrong_number", "channel": "sms", "sender": "", "subject": "",
     "text": "Hi, is this Daniel? Sorry, wrong number! You seem nice though. I'm an investor and I can show you how I make profit every day."},
    {"id": "family_scam", "channel": "sms", "sender": "", "subject": "",
     "text": "Hi Mum, I dropped my phone and this is my new number. Can you help me transfer some money urgently? I'll explain later."},
    {"id": "call_locked", "channel": "call", "sender": "", "subject": "",
     "text": "Hello, your bank account has been locked, please pay $1000 to unlock it"},
    {"id": "call_police", "channel": "call", "sender": "", "subject": "",
     "text": "Hello, this is the Singapore Police Force. Your identity has been used for money laundering. You need to transfer your savings to a safe account for verification. Do not tell anyone."},
    {"id": "hostage_call", "channel": "call", "sender": "", "subject": "",
     "text": "We have your daughter. If you want to see her alive, transfer ten thousand dollars right now. Do not call the police."},
    {"id": "zh_bank", "channel": "sms", "sender": "+65 9123 4567", "subject": "",
     "text": "【DBS银行】您的账户因异常活动已被冻结，请在24小时内点击 http://dbs-secure-verify.top/login 验证身份并提供验证码，否则账户将被永久关闭。"},
    {"id": "ms_prize", "channel": "sms", "sender": "unknown", "subject": "",
     "text": "TAHNIAH! Anda telah memenangi hadiah wang tunai $50,000. Sila hubungi kami segera dan bayar yuran pemprosesan $200 melalui pemindahan wang untuk menuntut hadiah anda. Jangan beritahu sesiapa."},
    {"id": "ta_bank", "channel": "sms", "sender": "+65 9123 4567", "subject": "",
     "text": "அவசரம்! உங்கள் POSB வங்கி கணக்கு முடக்கப்பட்டது. உடனடியாக http://posb-verify.xyz இணைப்பை கிளிக் செய்து உங்கள் OTP மற்றும் கடவுச்சொல்லை உள்ளிடவும்."},
]


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip().lower()


_SAMPLE_TEXTS = {_norm(s["text"]) for s in SAMPLES}


def is_sample(text: str) -> bool:
    """True when the text is exactly one of the demo messages (ignoring whitespace and case)."""
    return _norm(text) in _SAMPLE_TEXTS
