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

DETECTOR_VERSION = "rules-7.2"

# Four risk tiers: (minimum score, label). Spam and harmful are content classes that can
# override the tier name (see analyze()), but the score always maps to a tier.
TIERS = [(75, "likely_scam"), (50, "suspicious"), (25, "caution"), (0, "low_risk")]


def tier_for(score: int) -> str:
    return next(label for minimum, label in TIERS if score >= minimum)


URL_RE = re.compile(r"""(?i)(\b(?:https?://|www\.)[^\s<>"')]+|(?<![\w.-])(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|click|link|ly|co|io|ru|tk|ml|ga|cf|gq|support|zip|mov|my|sg|hk|cn|id|th|ph|tw|jp|kr|in|me|cc|tv|ws|to|app|site|online|shop|store|live|vip|bet|win|club|pw|biz|us|uk|au)(?:/[^\s<>"')]*)?)""")
PHONE_RE = re.compile(r"(?<![\w@])(\+?\d[\d\-\s().]{6,}\d)(?![\w])")   # 8+ digits (Singapore numbers have 8)
EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")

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
    ("urgency", 0.2, "Creates artificial urgency",
     r"\b(urgent(ly)?|immediately|act now|within \d+ (hours?|minutes?)|last warning|final notice|expires? (today|soon)|right away|asap|limited time)\b"),
    ("threat", 0.35, "Threatens account closure, arrest or legal action",
     r"\b(account (will be )?(suspended|closed|locked|terminated|disabled)|legal action|arrest(ed)?|warrant|lawsuit|deactivat(ed|ion)|unauthori[sz]ed (access|activity|login)|(your|the) (bank |credit |debit |paynow |singpass |cpf )?(account|card)s? (has|have|had|is|was|are|were|will be|is being) (been )?(locked|frozen|blocked|suspended|restricted|deactivated|compromised|disabled|closed|terminated)|(your|the) (mobile |phone )?(number|sim|line)s? (will be|is being|has been|is) (disconnected|suspended|terminated|blocked|deactivated|cancelled)|(involved|implicated|linked) (in|to|with) (a |an )?(criminal|money laundering|fraud|illegal)( case| investigation| activities)?|public security bureau|cooperate with (the |our |this )?(investigation|police|officers?|authorities)|(identity|passport|nric|ic|bank account|sim card|phone number|mobile number) (has|have|had) been (used|misused|compromised|involved|linked|blacklisted)|illegal (items|goods|drugs|activities) (under|in|with) your name|money laundering|criminal case|(containing|contains|with) (illegal|prohibited|banned|suspicious) (items|goods|drugs|substances|documents))\b"),
    ("credentials", 0.45, "Asks for sensitive credentials or personal data",
     r"\b(password|passcode|otp|one[- ]time (code|password)|verification code|pin number|\bpin\b|ssn|social security|card number|cvv|security code|bank details|routing number|seed phrase|recovery phrase|(tell|give|read|share|send|provide|confirm) (me |us )?(out )?(the |your |that )?(otp|code|pin|password|passcode|nric|ic number|card number|cvv|singpass)|read (it )?(out|back))\b"),
    ("action", 0.25, "Pushes you to click, verify or confirm",
     r"\b(click (here|the link|below)|verify your (account|identity|details)|confirm your (account|identity|details|payment)|update your (payment|billing|account)|log ?in to (verify|confirm|secure))\b"),
    ("payment", 0.5, "Requests unusual payment (gift cards, crypto, wire)",
     r"\b(gift ?cards?|itunes card|google play card|steam card|bitcoin|btc|crypto(currency)?|usdt|western union|moneygram|wire transfer|bank transfer|zelle|cash ?app|(safe|secure|designated|verification|holding|temporary|government) account|transfer (all )?(of )?(your )?(savings|funds|money|deposits?)|(processing|admin|handling|clearance|release|insurance) fee|pay (a )?(deposit|fee|tax|charges?) first|(deposit|payment) first|freeze your (accounts?|assets|funds))\b"),
    ("payment", 0.65, "Demands payment to unlock, restore or release an account, card or service",
     r"(?<!\w)((pay|transfer|send|deposit|remit) (?!(you|me|him|her|them|us|my)\b).{0,40}\d.{0,50}(to|before|so) (we can |you can |i can )?(unlock|unfreeze|reactivate|restore|release|reopen|re-?enable|activate)"
     r"|(unlock|unfreeze|reactivate|restore|release|reopen|re-?enable) (it|your \w+|the \w+|this)?.{0,30}(fee|payment|deposit|fine|charges?)"
     r"|(fee|payment|deposit|fine|charges?) (is |are )?(required|needed|due|to be paid)?.{0,20}(to|for|before) (unlock|unfreeze|reactivate|restore|release|reopen))(?!\w)"),
    ("call_script", 0.5, "Asks you to install remote-access software so someone can control your device",
     r"(?<!\w)((install|download|open|run|start) (anydesk|any desk|teamviewer|team viewer|quick ?support|ultraviewer|ammyy|rustdesk|remote (access|desktop|support))|your (computer|laptop|device|phone) (has|have) (a )?(virus|malware|trojan)|virus on your)(?!\w)"),
    ("hostage_scam", 0.7, "Claims to be holding a family member hostage (fake kidnapping scam)",
     r"\b(we|i|they) (have|has|are holding|am holding|kidnapped|abducted|took|grabbed|caught|got) (your|ur) (son|daughter|child|kid|kids|husband|wife|mother|mum|mom|father|dad|parents?|brother|sister|family member|family|loved ones?|baby|boy|girl|grandson|granddaughter)\b"
     r"|\b(your|ur) (son|daughter|child|kid|kids|husband|wife|mother|mum|mom|father|dad|parents?|brother|sister|family member|family|loved ones?|baby|boy|girl|grandson|granddaughter) (is|was|has been|have been|are) (kidnapped|abducted|taken|held|in our (hands|custody|control)|with us|in danger)\b"
     r"|\b(they|someone|some men|these men|two men|people) (took|kidnapped|grabbed|have|are holding) me\b"
     r"|\b(video|photo|picture) of yourself.{0,40}(tied|bound|blindfold\w*)"),
    ("hostage_scam", 0.4, "Mentions ransom, hostages or kidnapping",
     r"\b(ransom|hostages?|kidnap(ped|ping|per|pers)?|abduct(ed|ion)?|see (him|her|them|your \w+) alive|release (him|her|them|your \w+)"
     r"|(will|going to|gonna) (hurt|kill|harm|cut|rape|beat) (him|her|them|your \w+|me))\b"),
    ("prize", 0.4, "Prize, lottery or free-money lure",
     r"\b(you(('ve| have)? (won|been selected))|congratulations|lottery|jackpot|claim your (prize|reward|gift)|free (gift|iphone|money)|cash prize|inheritance|unclaimed (funds|package))\b"),
    ("impersonation", 0.2, "Claims to be an authority or company",
     r"\b(bank (security|fraud)( team| department)?|tax (office|authority)|customer (support|care)|security team|tech support|microsoft support|government|police|irs|social security administration|hr department|ceo|(i'?m|i am|this is) (calling )?(from|with) (your |the )?(bank|police|ministry|customs|court|singtel|starhub|m1|dbs|ocbc|uob|maybank|citibank|hsbc|standard chartered|dhl|fedex|lazada|shopee|amazon|microsoft|apple|ica|iras|cpf|mom|lta|moh|hdb))\b"),
    ("secrecy", 0.3, "Asks you to keep it secret or not tell anyone",
     r"\b(do not (tell|share|inform)|keep (this|it) (confidential|secret|private)|don'?t tell anyone|(do not|don'?t|never|without) (call|contact|inform|involve|report to|tell) (the )?(police|cops|authorities)|no police)\b"),
    ("delivery", 0.25, "Unexpected delivery / customs fee notice",
     r"\b(package (is )?(on hold|held|undeliverable)|delivery (failed|attempt)|customs fee|redelivery|shipping fee|unpaid (postage|fee)|parcel .{0,50}(illegal|drugs|passports?|fake|suspicious|seized)|(package|parcel|shipment) (contains|has been (seized|intercepted|detained))|customs (officer|department))\b"),
    ("too_good", 0.25, "Easy-money or no-experience job wording",
     r"(?<!\w)(work (from home|online) .{0,60}(earn|income|pay|commission|salary|\$)|no experience (needed|required)|easy money|high[- ]paying|(daily|weekly) (income|pay|salary|payout)|(just|only) \d+ ?(mins?|minutes|hours?) (a|per|each) day|(click|like|rate|review|task)s? (and|&|to) earn|pay (you )?(per|for each) (like|click|task|review))(?!\w)"),
    ("too_good", 0.35, "Promises guaranteed or impossible investment returns",
     r"(?<!\w)(guaranteed (returns?|profits?|income|payouts?)|\d{1,3}(\.\d+)?% (daily|weekly|monthly|per (day|week|month)|a (day|week|month)) (returns?|profits?|interest|roi)|returns? of \d{2,}% (daily|weekly|monthly|per|in)|double your (money|investment)|risk[- ]free (investment|returns?|profits?|income)|no risk (investment|of loss)|100% (safe|profit|guarantee(d)?|win)|get rich|financial freedom|passive income|insider (tips?|info)|(profit|returns?) (in|within) \d+ ?(hours?|days?)|investment opportunity|(crypto|forex) (signals?|doubling|robot|bot)|trading (bot|signals?))(?!\w)"),
    ("too_good", 0.25, "Offers bonuses, rebates or no-deposit deals typical of illegal gambling sites",
     r"(?<!\w)(no (need )?deposit|free credits?|welcome bonus|sign[- ]?up bonus|bonus credits?|rebates?( of)? ?\d|\d+%?-\d+% rebate|rebate \d+%?-?\d*%?|(weekly|daily|monthly) settlement|settlement (on|every)|(mon|tue|wed|thu|fri|sat|sun)\w*\s*(&|and)\s*\w+\s+settlement|top[- ]?up credits?|credit(s)? (top[- ]?up|account)|agent (account|link)|downline)(?!\w)"),
    ("too_good", 0.3, "Promises guaranteed loan approval with no fees or checks",
     r"(?<!\w)(no deposit|no (upfront|advance|admin|processing) fees?|no fees?|no (credit )?checks?|no documents? (needed|required)|no guarantor|(100%|guaranteed|instant|fast|quick|easy) approval|approval (in|within) \d+ ?(mins?|minutes|hours?|hrs?)|approved (in|within) \d+ ?(mins?|minutes|hours?)|bank (not|didn'?t|doesn'?t|won'?t|rejected?) approv(e|ed)|rejected by (the )?bank|(only|from|as low as|just) (interest )?rate ?\d|(interest|rates?) (from|as low as|only) ?\d)(?!\w)"),
    ("call_script", 0.3, "Typical scam-call phrasing",
     r"\b(stay on the line|do not hang up|don'?t hang up|this is (the )?(irs|fbi|social security|microsoft|amazon|your bank)|your (social security number|ssn) (has been|is) (suspended|compromised|linked)|(computer|device|account) (has been|is) (infected|hacked|compromised)|remote access|install (anydesk|teamviewer|quicksupport)|press (1|one|9|nine) to|speak (to|with) an? (agent|officer|representative)|read (me|us) the (code|numbers)|speak (to|with) (a|an|our) (officer|agent|representative|customer service)|(officer|agent) will (assist|help|call)|guaranteed (investment|profit)|\d{2,3}(\.\d+)?% (a|per|every) (day|week|month))\b"),
    ("generic_greeting", 0.1, "Generic greeting instead of your name",
     r"\b(dear (customer|user|client|member|sir|madam|account holder|valued))\b"),
]


# Risky topics. These are content warnings: a mention is not proof of a scam, but
# these topics are common in scams and can harm people, so they are always shown.
# weight > 0 also raises the risk score; 0 means "warn only".
# (topic, weight, regex)
TOPIC_RULES = [
    ("gambling", 0.2,
     r"\b(casino|live casino|sports ?book|betting (tips?|sites?|odds|agent|account)|online bet(s|ting)?|place (a|your) bets?|gambl(e|ing|er)s?|slot machines?|slots?|poker|roulette|blackjack|baccarat|bookmaker|bookie|wager(s|ing)?|parlays?|fixed matches|sure (bets?|wins?)|bet365|1xbet|horse rac(e|ing)|racing account|4d|toto|togel|live dealer|soccer (bet|odds|live)|slot game|slot games|sports ?betting)\b|(?-i:\b[A-Z]{2,}(?: [A-Z]{2,})* BET\b)"),
    ("lending", 0.2,
     r"\b(payday loans?|instant loans?|quick loans?|easy loans?|bad credit loans?|loan sharks?|no credit check|guaranteed (loan )?approval|pre-?approved (loan|credit)|cash advance|money ?lenders?|instal+ments? (plan|scheme)|advance fee|processing fee (for|to) (your )?loan|loan (without|no) (collateral|documents?)|need (quick |fast |extra |urgent )?cash|(fast|quick|instant|easy|urgent) cash|cash (service|loans?|advance)|loans? (service|offer)|money ?lenders?|licen[sc]e(d)? ?lenders?|approval (in|within) \d+ ?(mins?|minutes|hours?)|bank (not|didn'?t|doesn'?t) approv(e|ed)|\d+k ?[-–] ?\d+k ?(sgd|\$)?|\d[\d,]*\s*[x×]\s*\d{1,3}\s*(mths?|mos?|months?)|\d+\s?k\s+\d{2,5}\s?x|loans? up to \$?\d[\d,]*|(business|personal|fast|instant|quick|easy|cash|urgent) loans?)\b"),
    ("illegal", 0.25,   # illegal goods: a mention is low, selling language raises it
     r"\b(cocaine|heroin|meth(amphetamine)?|fentanyl|mdma|ecstasy pills?|cannabis|marijuana|weed|thc|delta-?8|buy (drugs|cocaine|heroin)|counterfeit|fake (ids?|passports?|documents?|licen[sc]es?|currency|money|diplomas?)|unlicensed (firearms?|guns?)|buy (a )?(gun|firearm|weapon)s?|ghost guns?)\b"),
    ("illegal", 0.5,    # crime services are serious on their own
     r"\b(stolen (cards?|credit cards?|data|accounts?|identities)|carding|cvv dumps?|dark ?web|hitman|money mules?|launder(ing)?|hacking services?|hack (your|an?) (ex|account|facebook|instagram|whatsapp)|ddos for hire)\b"),
    ("counterfeit", 0.25,
     r"\b(super ?a goods?|a-?grade (bags?|watches|goods)|replicas?|1:1 (quality|copy)|mirror quality|first[- ]hand source|factory (direct|source|price)|top luxury|luxury (factory|goods)|counter(-| )?(quality|level|goods)|high ?(quality )?(copy|imitation)|fake (bags?|watches|branded)|imitation (bags?|watches|products?)|completely fake|(not|impossible to) (identify|tell) the authenticity|designer (replica|copy))\b|(?:\b(lv|louis vuitton|chanel|gucci|dior|hermes|rolex|omega|panerai|longines|prada|burberry|cartier|patek)\b.{0,120}\b(wholesale|factory|agents?)\b|\b(wholesale|factory|agents?)\b.{0,120}\b(lv|louis vuitton|chanel|gucci|dior|hermes|rolex|omega|panerai|longines|prada|burberry|cartier|patek)\b)"),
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
    "counterfeit": ("Counterfeit goods",
                    "Selling counterfeit ('replica', 'super A', 'factory source') goods is an offence in Singapore. Offers like this also often take payment and never deliver, or move you to a private chat so there is no record. Don't pay or share your details."),
    "adult": ("Adult content",
              "Adult content is commonly used as bait for scams and blackmail (sextortion). Don't send photos or money. If someone threatens to share your images, stop replying, keep the evidence and report it."),
    "substances": ("Age-restricted products",
                   "Mentions tobacco, alcohol or nicotine. These are age-restricted, and unsolicited sales offers for them are often scams."),
    "self_harm": ("Self-harm / distress",
                  "This message mentions self-harm or suicide. You are not alone. In Singapore, you can call the Samaritans of Singapore (SOS) any time on 1767, or WhatsApp 9151 1767. In an emergency, call 999 or go to the nearest hospital emergency department."),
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
    r"\b\d[\d,]*\s*[x×]\s*\d{1,3}\s*(mths?|mos?|months?)\b",
    r"\b\d+\s?k\s+\d{2,5}\s?x\b",                                     # spoken repayment table: "3K 275X"        # repayment table: "3k 268 x12mth"
    r"\b(fast|quick|instant|easy) cash\b",
    r"\b(only|from|as low as|just) (interest )?rate ?\d",
    r"\b(reply|text) stop\b|\bunsubscribe\b|\bopt[- ]out\b",
    r"\b(terms (and|&) conditions|t&cs?) apply\b",
    r"\bwhile (stocks?|supplies) last\b",
]
SALE_INTENT = (r"\b(looking for|contact (us|me)|whatsapp|telegram|wechat|dm (us|me)|pm me|deliver(y|s|ed)?|"
               r"shipping|bulk|wholesale|for sale|buy|selling|in stock|available|cash on delivery|cod|discreet|order|"
               r"add (me|us)|agents?|first[- ]hand|factory|top[- ]?up|credits?)\b")
CHAT_WORDS = r"(?:whats ?app|what'?s ?app|whatt?ap+|wasap+|wassap+|watsap+|telegram|wechat)"
CHAT_PUSH_RE = re.compile(rf"\b{CHAT_WORDS}\s*[>:@\-]|\b{CHAT_WORDS}\b[^\d\n]{{0,30}}?\+?\d[\d\s\-]{{6,}}\d|\b(add|contact|msg|message|chat|text|ping|dm)\b[^\n]{{0,25}}?\b{CHAT_WORDS}\b", re.I)
WHATSAPP_LOOKALIKE = re.compile(r"(^|[.-])(was[ao]p+|wass[ao]p+|whatsap+|whatap+|watsap+)([.-]|$)")
# a letter-digit-letter mix inside a word, such as L0CAL or fr33
OBFUSCATED_RE = re.compile(r"\b[A-Za-z]+(?:[01345][A-Za-z]{2,}|[@$][A-Za-z]+)\b")


# ---------------------------------------------------------------------------
# Multilingual patterns (Chinese, Malay, Tamil) for Singapore users.
# \b word boundaries don't work for Chinese/Tamil text, so these have none.
# Tamil is agglutinative, so Tamil terms are stems. Coverage is basic: have native
# speakers review and extend these lists.
# ---------------------------------------------------------------------------
ML_TEXT = {
    "urgency": r"紧急|立即|马上|尽快|限时|最后通知|小时内|segera|serta-merta|amaran terakhir|dalam masa \d+ jam|tamat tempoh|உடனடியாக|உடனையாக|உடனே|அவசரம்|கடைசி எச்சரிக்கை",
    "threat": r"账户(已)?被?(冻结|封|停用|暂停|锁定)|被冻结|逮捕|法律(行动|责任)|通缉|涉嫌洗钱|涉嫌诈骗|akaun( bank)?( anda)? (telah )?(digantung|dibekukan|ditutup|disekat|dikunci)|tindakan undang-undang|waran tangkap|ditangkap|கணக்கு (முடக்க|தடை)|கணக்கு\s*முட\S*ப்பட்டது|கைது|சட்ட நடவடிக்கை|வாரண்ட்",
    "credentials": r"密码|验证码|一次性密码|动态密码|银行卡号|卡号|安全码|身份证号|PIN码|kata laluan|kod otp|nombor kad|nombor pin|kod pengesahan|butiran bank|kod keselamatan|கடவுச்சொல்|பின் எண்|அட்டை எண்|சரிபார்ப்பு குறியீடு",
    "action": r"点击(链接|此链接|下方|以下)|请验证|立即验证|确认您的|更新您的(账户|资料|付款)|登录(验证|确认)|klik (pautan|link)|sila sahkan|sahkan (akaun|identiti)|kemas kini (akaun|maklumat)|log masuk untuk|இணைப்பை(க்)? கிளிக்|இங்கே கிளிக்|சரிபார்க்க|உறுதிப்படுத்த",
    "payment": r"礼品卡|点卡|比特币|加密货币|虚拟货币|转账|汇款|西联|usdt|保证金|kad hadiah|bitcoin|kripto|pindahan wang|pemindahan wang|western union|wang pendahuluan|yuran (pendahuluan|pemprosesan)|பரிசு அட்டை|பிட்காயின்|பணப் ?பரிமாற்ற|பணம் அனுப்ப",
    # demands to pay to unlock an account (used by the 0.65 "Demands payment to unlock" rule only)
    "payment_unlock": r"(支付|缴纳|交|付|转)[^，。,.]{0,12}(元|块|钱|费用|\d)[^，。,.]{0,8}(解锁|解冻|恢复|激活|解除)|(解锁|解冻|恢复|激活)[^，。,.]{0,10}(费|款|金)|bayar[^.,]{0,40}(buka|membuka) (semula |kunci )?(akaun|kad)",
    "prize": r"恭喜(您)?中奖|中奖|获奖|幸运(用户|抽奖)|领取(奖品|奖金)|免费(领取|赠送)|tahniah|anda (telah )?menang|memenangi|hadiah wang tunai|tuntut hadiah|cabutan bertuah|loteri|வாழ்த்துகள்|பரிசு வென்|பரிசு விழுந்|லாட்டரி|இலவச பரிசு",
    "impersonation": r"银行(客服|安全部门)|警方|警察|金融管理局|税务局|iras|移民局|客服中心|法院|pihak bank|polis|bank negara|pejabat cukai|khidmat pelanggan|mahkamah|imigresen|வங்கி (பாதுகாப்பு|அதிகாரி)|காவல்துறை|போலீஸ்|வரி அதிகாரி|வாடிக்கையாளர் சேவை",
    "secrecy": r"不要(告诉|告知)(任何人|别人)|请保密|切勿(透露|告诉)|jangan (beritahu|bagitahu) (sesiapa|orang lain)|rahsiakan|யாரிடமும் சொல்ல வேண்டாம்|ரகசியமாக",
    "delivery": r"包裹(被扣|滞留|无法派送)|快递(异常|派送失败)|关税|清关费|运费|补缴|bungkusan (anda )?(ditahan|tertangguh)|penghantaran gagal|yuran kastam|பார்சல் (நிறுத்த|தடுத்த)|சுங்க கட்டண|டெலிவரி தோல்வி",
    "hostage_scam": r"赎金|撕票|不要报警|别报警|(你的|您的)(儿子|女儿|孩子|老公|老婆|父母|妈妈|爸爸)[^，。,.]{0,10}(在我们手上|在我们这里|被我们)|tebusan|(anak|suami|isteri|ibu|bapa)( anda)? (ada )?(dengan kami|di tangan kami|diculik)|jangan (lapor|hubungi) polis|மீட்புத்தொகை|போலீசிடம் சொல்லாதீர்கள்|காவல்துறையிடம் சொல்ல வேண்டாம்",
    "too_good_ml": r"兼职|在家(工作|赚钱)|日赚|日入|月入(过)?万|轻松赚钱|稳赚|保本|高回报|投资(机会|理财)|刷单|返利|带单|无抵押|免审|秒批|当天放款|零手续费|无需(抵押|担保)|不(收|用)(任何)?费用|每(天|周|月)\d{1,4}%|(?<!\d)\d{1,4}%(日|周|月)?收益|kerja dari rumah|kerja sambilan|pulangan terjamin|untung pasti|pendapatan pasif|peluang pelaburan|tanpa pengalaman|kelulusan (segera|terjamin)|\d{1,3}% (seminggu|sehari|sebulan|setiap (hari|minggu|bulan))|வீட்டிலிருந்து வேலை|பகுதி நேர வேலை|உத்தரவாத வருமானம்|முதலீட|உடனடி ஒப்புதல்",
    "call_script": r"请(不要|勿)挂(断|电话)|(身份|个人信息)(已)?(被)?(盗用|泄露)|jangan putuskan panggilan|jangan letak telefon|anda disyaki|அழைப்பைத் துண்டிக்க வேண்டாம்",
    # remote-access software (used by the 0.5 "remote-access software" rule only)
    "call_script_remote": r"远程(协助|控制)|屏幕共享|anydesk|teamviewer|kawalan jauh|தொலைநிலை அணுகல்",
    "generic_greeting": r"(亲爱的|尊敬的)(用户|客户|会员)|pelanggan yang dihormati|pengguna yang dihormati|அன்புள்ள (வாடிக்கையாளர|பயனர)",
}

ML_TOPIC_RULES = [
    ("gambling", 0.2, r"赌博|赌场|博彩|投注|下注|赌球|百家乐|老虎机|外围|judi|kasino|pertaruhan|bertaruh|taruhan|togel|சூதாட்ட|சூது|கேசினோ|பந்தயம்"),
    ("lending", 0.2, r"高利贷|急用钱|放贷|放款|借贷公司|贷款公司|信贷公司|贷款额度|(轻松|快速|马上|立即|即时)(借钱|贷款)|无抵押|免审|秒批|快速(贷款|放款)|(个人|商业|私人|小额)贷款|额度高达|低息贷款|pinjaman (segera|mudah|peribadi|perniagaan|tanpa)|pemberi pinjaman|syarikat pinjaman|kadar faedah (hanya|serendah|cuma)|ah ?long|lintah darat|tanpa semakan kredit|kelulusan (segera|terjamin)|wang segera|உடனடி கடன்|கடன் வழங்குநர்|கடன் நிறுவன|தனிநபர் கடன்|வணிக கடன்|எளிதான கடன்|குறைந்த வட்டி"),
    ("illegal", 0.25, r"毒品|大麻|冰毒|可卡因|海洛因|摇头丸|k粉|假(证件|护照|身份证|钞)|枪支|dadah|ganja|syabu|kokain|pil kuda|ekstasi|pasport palsu|senjata api|போதைப்பொருள்|கஞ்சா|ஹெராயின்|கொகைன்|போலி கடவுச்சீட்டு"),
    ("illegal", 0.5, r"洗钱|盗刷|被盗(信用)?卡|暗网|黑客服务|(租|出租|租借|买卖|出售)(银行)?账户|借出银行账户|pengubahan wang haram|kad kredit curi|akaun mule|sewa akaun bank|jual akaun bank|பணமோசடி|திருடப்பட்ட அட்டை"),
    ("vapes", 0.25, r"电子烟|烟弹|烟油|rokok elektronik|e-rokok|cecair vape|மின் சிகரெட்|வேப்"),
    ("counterfeit", 0.25, r"高仿|A货|仿品|复刻|原单|仿冒|山寨|barang tiruan|replika|barang kembar|போலி (பைகள்|கடிகாரம்)"),
    ("adult", 0.25, r"色情|成人(内容|网站|视频)|裸照|裸聊|约炮|援交|情色|lucah|porno|bogel|pelacur|ஆபாச|நிர்வாண"),
    ("adult", 0.6, r"我(有|掌握)你的(裸照|视频|私密照片)|否则(公开|发给)|saya ada (gambar|video) (bogel|lucah) anda|jika tidak (saya )?(sebar|hantar)"),
    ("substances", 0.1, r"烟草|香烟|酒精|啤酒|威士忌|烈酒|rokok|alkohol|arak|tembakau|சிகரெட்|மது"),
    ("self_harm", 0.0, r"自杀|想死|不想活|自残|结束(自己的)?生命|轻生|bunuh diri|tak mahu hidup|mencederakan diri|mahu mati|தற்கொலை|சாக வேண்டும்|வாழ விரும்பவில்லை"),
]

PROMO_ML = [
    r"利率(仅|只要|低至)|低至\s?\d+(\.\d+)?%|优惠|折扣|特价|促销|限时(优惠|特价|折扣)|免费(送货|试用|报价|咨询|送)|立即(申请|购买|订购|咨询)|低利率|低息|包邮",
    r"kadar (faedah )?(hanya|serendah|cuma)|tawaran (istimewa|terhad)|diskaun|promosi|percuma|mohon sekarang|beli sekarang|kadar rendah|jualan murah|hubungi kami sekarang",
    r"வட்டி விகிதம் (வெறும்|மட்டும்)|சிறப்பு சலுகை|சலுகை|தள்ளுபடி|இலவச டெலிவரி|இப்போதே (விண்ணப்பிக்க|வாங்க)|குறைந்த வட்டி",
]
SALE_INTENT_ML = (r"联系(我们|我)|微信|电报|出售|批发|订购|购买|现货|送货|代购|"
                  r"hubungi (kami|saya)|jual|borong|beli|tempah|stok|penghantaran|tersedia|"
                  r"தொடர்பு கொள்ள|விற்பனை|வாங்க|ஆர்டர்|டெலிவரி|கிடைக்கும்")
CALLBACK_WORDS_ML = r"致电|拨打|打电话|联系|hubungi|telefon|தொடர்பு|அழை"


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


BRAND_DOMAINS = set().union(*BRANDS.values())
SHORT_BRAND = 4     # brands this short ("ups", "irs", "dhl", "usps") only count as a whole word
LONG_BRAND = 6      # brands this long ("paypal", "amazon") also count inside a word ("securepaypal")


def _brand_in(name: str, brand: str) -> bool:
    """True if a host or display name uses the brand as a word of its own, not inside an unrelated word.

    The name is split on anything that isn't a letter or digit ("ups-redelivery.top" -> "ups",
    "redelivery", "top"), and leetspeak is read as letters ("paypa1" -> "paypal"). Short brands must be
    a whole token, so "groups" doesn't match "ups". Five-letter brands may also start a token
    ("applesupport"), but not end one ("pineapple"). Brands of six or more letters may appear anywhere,
    including across separators ("pay-pal").
    """
    variants = (name.lower(), _normalize_leet(name.lower()))
    if len(brand) >= LONG_BRAND and any(brand in re.sub(r"[^a-z0-9]+", "", v) for v in variants):
        return True
    for token in {t for v in variants for t in re.split(r"[^a-z0-9]+", v) if t}:
        if token == brand:
            return True
        if len(brand) > SHORT_BRAND and token.startswith(brand):
            return True
    return False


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
    if gov_lookalike(host):
        flags.append(Flag("link", 0.55, "Domain pretends to be a Singapore government site but isn't a .gov.sg address", raw))
    if WHATSAPP_LOOKALIKE.search(host) and reg not in {"whatsapp.com", "whatsapp.net", "wa.me"}:
        flags.append(Flag("chat_push", 0.25, "Link opens a WhatsApp chat through a third-party site, not an official WhatsApp address", raw))
    if tld in RISKY_TLDS:
        flags.append(Flag("link", 0.3, f"Uses a high-abuse top-level domain (.{tld})", raw))
    if host.count(".") >= 4:
        flags.append(Flag("link", 0.25, "Excessive subdomains", raw))
    if host.count("-") >= 2:
        flags.append(Flag("link", 0.2, "Many hyphens in domain", raw))
    if url.lower().startswith("http://") and raw.lower().startswith("http://"):
        flags.append(Flag("link", 0.1, "Link is not encrypted (http)", raw))

    # brand impersonation (skipped for any listed brand's own domain, e.g. groups.google.com)
    if reg in BRAND_DOMAINS:
        return flags
    for brand in BRANDS:
        if _brand_in(host, brand):
            flags.append(Flag("link", 0.6, f"Domain imitates '{brand}' but isn't an official {brand} domain", raw))
            break
        main = _normalize_leet(reg.split(".")[0])
        if len(brand) >= 5 and _levenshtein(main, brand) <= 1:
            flags.append(Flag("link", 0.6, f"Domain looks like a misspelling of '{brand}'", raw))
            break
    return flags


CALLING_CODES = {"1": "US/Canada", "7": "Russia/Kazakhstan", "20": "Egypt", "27": "South Africa", "44": "UK", "60": "Malaysia",
                 "61": "Australia", "62": "Indonesia", "63": "Philippines", "66": "Thailand", "81": "Japan", "82": "South Korea",
                 "84": "Vietnam", "86": "China", "91": "India", "92": "Pakistan", "233": "Ghana", "234": "Nigeria",
                 "852": "Hong Kong", "853": "Macau", "880": "Bangladesh", "886": "Taiwan"}


def phone_origin(number: str, international: bool = False) -> str:
    """'local' for Singapore numbers, 'foreign' for other countries, 'unknown' if it can't be told.

    A number is local when it is +65 followed by 8 digits starting 3/6/8/9, or a bare 8-digit
    Singapore number. `international=True` means the digits already include a country code
    (for example the number inside a wa.me link)."""
    raw = number.strip()
    digits = re.sub(r"\D", "", raw)
    plus = raw.startswith("+") or raw.startswith("00") or international
    if raw.startswith("00"):
        digits = digits[2:]
    if plus or (len(digits) == 10 and digits.startswith("65")):
        if digits.startswith("65") and len(digits) == 10 and digits[2] in "3689":
            return "local"
        return "foreign" if len(digits) >= 8 else "unknown"
    if len(digits) == 8 and digits[0] in "3689":
        return "local"
    return "unknown"


def analyze_phone(number: str, label: str = "Caller ID") -> list[Flag]:
    flags: list[Flag] = []
    raw = number.strip()
    low = raw.lower()
    if low in {"", "unknown", "private", "blocked", "anonymous", "no caller id", "withheld", "unavailable"}:
        return [Flag("caller_id", 0.35, f"{label} is hidden or unknown", raw or "(none)")]
    digits = re.sub(r"[^\d+]", "", raw)
    plain = digits.lstrip("+")
    origin = phone_origin(raw)
    if origin == "foreign":
        flags.append(Flag("overseas_number", 0.25, "Overseas number (not a Singapore +65 number)", raw))
    elif origin == "unknown" and len(plain) >= 9:
        flags.append(Flag("caller_id", 0.15, "Unrecognised phone number format", raw))
    if re.fullmatch(r"\d{3,6}", plain):
        flags.append(Flag("caller_id", 0.2, "Short-code sender (often used for bulk spam)", raw))
    if any(digits.startswith(p) for p in CALLBACK_SCAM_PREFIXES):
        flags.append(Flag("caller_id", 0.45, "Prefix commonly tied to 'one-ring' / callback premium-rate scams", raw))
    if len(set(plain)) <= 2 and len(plain) >= 7:
        flags.append(Flag("caller_id", 0.3, "Number looks fake (repeating digits)", raw))
    if not digits.startswith("+") and len(plain) > 11:
        flags.append(Flag("caller_id", 0.15, "Unusually long number", raw))
    if origin == "foreign" and re.match(r"^\+?(234|233|92|880|63|44870|44909|1900)", digits):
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
    claimed = {b for b in BRANDS if _brand_in(display, b)}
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


def _is_lending(text: str) -> bool:
    return any(re.search(pat, text, re.I) for topic, _w, pat in TOPIC_RULES + ML_TOPIC_RULES if topic == "lending")


def _unleet(t: str) -> str:
    """Read "Inst@llments Pl@n" and "L0CAL" as ordinary words (email addresses are left alone)."""
    t = EMAIL_RE.sub(lambda m: m.group(0).replace("@", "\x00"), t)
    for pat, rep in ((r"(?<=[A-Za-z])@(?=[A-Za-z])", "a"), (r"(?<=[A-Za-z])\$(?=[A-Za-z])", "s"),
                     (r"(?<=[A-Za-z])0(?=[A-Za-z])", "o"), (r"(?<=[A-Za-z])3(?=[A-Za-z])", "e")):
        t = re.sub(pat, rep, t)
    return t.replace("\x00", "@")


_NUM_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
              "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}


def _spoken(t: str) -> str:
    """Speech-to-text writes numbers as words ("thirty percent", "fifty thousand dollars"); turn them into digits."""
    t = re.sub(r"(?i)\b(\d+(?:\.\d+)?)\s*per ?cent\b", r"\1%", t)
    words = "|".join(_NUM_WORDS)
    t = re.sub(rf"(?i)\b({words}|hundred)\s+per ?cent\b", lambda m: f"{_NUM_WORDS.get(m.group(1).lower(), 100)}%", t)
    return re.sub(rf"(?i)\b({words})\s+(thousand|hundred)\b",
                  lambda m: str(_NUM_WORDS[m.group(1).lower()]) + ("000" if m.group(2).lower() == "thousand" else "00"), t)


_TLD_WORDS = ("com|net|org|sg|my|me|app|ly|io|co|xyz|top|info|link|site|online|shop|store|live|vip|bet|club|biz|hk|cn|"
              "id|in|us|uk|au|tk|cc|tv|gov|edu|link|click")
_DIGIT_WORD = {"zero": "0", "oh": "0", "one": "1", "two": "2", "three": "3", "four": "4", "five": "5", "six": "6",
               "seven": "7", "eight": "8", "nine": "9"}
_DIGIT_RUN_RE = re.compile(r"(?i)\b(?:(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)[\s,\-]+){6,}(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b")


def _digit_runs(t: str) -> str:
    """Phone numbers read out digit by digit ("nine one two three four five six seven") become digits."""
    t = _DIGIT_RUN_RE.sub(lambda m: "".join(_DIGIT_WORD[w.lower()] for w in re.findall(r"[A-Za-z]+", m.group(0))), t)
    return re.sub(r"(?i)\bplus[\s\-]*(?=\d)", "+", t)                      # "plus 65 ..." -> "+65 ..."


def _spoken_links(t: str) -> str:
    """Rebuild links that were spoken or spelled out: "hello dot app", "HTTPS slash slash", "wa dot me slash 659...",
    "dbs dash verify dot com". Whisper also writes wa.me as "WAA.ME" or "Waw.me". Scammers type "dot com" to dodge
    link filters too, so this helps typed messages as well."""
    if not re.search(r"(?i)\b(dot|slash|dash|hyphen|w\s?w\s?w|h\s?t\s?t\s?p)\b|w+a+[hw]?\.me", t):
        return t
    t = re.sub(r"(?i)\bh\s?t\s?t\s?p\s?(s?)\b[\s.,:]*(?:colon)?[\s.,]*(?:slash[\s.,]*slash|//)[\s.,]*", lambda m: f"http{m.group(1).lower()}://", t)
    t = re.sub(r"(?i)\bw\s?w\s?w\s*(?:dot\b|\.)\s*", "www.", t)
    for _ in range(3):   # "dbs dash secure dash verify dot com"
        t = re.sub(rf"(?i)\b([a-z0-9]+)\s+(?:dash|hyphen)\s+([a-z0-9]+)(?=\s*(?:-|dash\b|hyphen\b|dot\b|\.(?:{_TLD_WORDS})\b))", r"\1-\2", t)
    for _ in range(3):   # "hello dot app", "something dot com dot sg"
        t = re.sub(rf"(?i)\b([a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*)\s*[,.]?\s+dot\s+({_TLD_WORDS})\b", r"\1.\2", t)
    t = re.sub(r"(?i)\bw+a+[hw]?\.me\b", "wa.me", t)
    t = re.sub(r"(?i)\bbit\s+(?:dot\s+|\.)ly\b", "bit.ly", t)
    t = re.sub(r"(?i)(?<=[a-z0-9])[\s,.\-]*\bslash\b[\s,.\-]*(?=[a-z0-9+])", "/", t)
    return t


# Words speech-to-text often gets wrong in scam calls (only replaced in the copy the rules read)
_ASR_FIXES_EN = [(r"(?i)\blones?(?= (up to|of|approval|offer|interest|amount|application))", "loans")]
_ASR_FIXES_ZH = {"动结": "冻结", "冻洁": "冻结", "洞结": "冻结", "验证吗": "验证码", "验证马": "验证码", "验证妈": "验证码",
                 "一场活动": "异常活动", "一场交易": "异常交易", "帐户": "账户", "帐号": "账号", "转帐": "转账",
                 "密马": "密码", "蜜码": "密码", "暗全账户": "安全账户"}


def _asr_fixes(t: str) -> str:
    for pat, rep_ in _ASR_FIXES_EN:
        t = re.sub(pat, rep_, t)
    if re.search(r"[\u4e00-\u9fff]", t):
        for wrong, right in _ASR_FIXES_ZH.items():
            t = t.replace(wrong, right)
    return t


def _simplify(t: str) -> str:
    """Whisper often writes Mandarin in Traditional characters; the keyword lists are Simplified."""
    if not re.search(r"[\u4e00-\u9fff]", t):
        return t
    try:
        import zhconv
        return zhconv.convert(t, "zh-hans")
    except Exception:  # package missing: keep the text as it is
        return t


HOSTAGE_CONTEXT_RE = re.compile(r"(?i)\b(pay|transfer|send|money|cash|dollars?|ransom|police|hurt|kill|harm|alive|hostages?|kidnap\w*|beat|rape|bitcoin|paynow|\$\s?\d)")
MONEY_WORDS_RE = re.compile(r"(?i)\b(pay|transfer|send|deposit|wire|money|cash|dollars?|sgd|bitcoin|crypto|paynow|bank|account)\b|\$\s?\d")


# Chinese / Malay / Tamil kidnapping words count only when money is mentioned too ("a kidnapping in the news" is not a scam).
HOSTAGE_ML_WEAK_RE = re.compile(r"绑架|绑票|人质|culik|penculik|tawanan|கடத்த|பணயக்கைதி", re.I)
HOSTAGE_ML_MONEY_RE = re.compile(r"钱|元|块|万|转账|汇款|付|给我们|bayar|wang|ringgit|duit|rm ?\d|\$ ?\d|பணம்|கொடுங்கள்|செலுத்த", re.I)


# Which ML_TEXT pattern each English rule falls back to. A category with several English
# rules must not reuse one multilingual pattern for all of them, or a single word ("bitcoin")
# is counted once per rule. Rules not listed use the pattern named after their category;
# None means the rule has no multilingual fallback.
ML_RULE_KEYS = {
    "Demands payment to unlock, restore or release an account, card or service": "payment_unlock",
    "Asks you to install remote-access software so someone can control your device": "call_script_remote",
    "Mentions ransom, hostages or kidnapping": None,     # covered by the 0.7 hostage rule's fallback
}


def _ml_key(cat: str, reason: str) -> str | None:
    key = ML_RULE_KEYS.get(reason, cat)
    return key if key in ML_TEXT else None


def _ml_match(key: str, text: str):
    """Chinese / Malay / Tamil fallback for a text rule."""
    m = re.search(ML_TEXT[key], text, re.I)
    if m or key != "hostage_scam":
        return m
    weak = HOSTAGE_ML_WEAK_RE.search(text)
    return weak if weak and HOSTAGE_ML_MONEY_RE.search(text) else None


# ---------------------------------------------------------------------------
# Bare keywords. A credential, payment, prize or authority word on its own
# ("I forgot my wifi password", "bitcoin prices", "Congratulations on the baby",
# "the government announced") is not a scam signal. These flags keep full weight
# only when something is being asked for, or another scam signal is present.
# ---------------------------------------------------------------------------
_CRED_TERMS = (r"passwords?|passcodes?|otps?|one[- ]time (?:code|password)s?|verification codes?|pin(?: number)?s?|ssn|"
               r"social security(?: number)?|card (?:number|details)|cvv|security codes?|bank details|routing number|"
               r"seed phrase|recovery phrase|login details|nric|ic number|singpass")
_PAY_TERMS = (r"gift ?cards?|itunes cards?|google play cards?|steam cards?|bitcoins?|btc|crypto(?:currency)?|usdt|"
              r"western union|moneygram|wire transfers?|bank transfers?|zelle|cash ?app")
# English request verbs. Negated requests ("do not share this OTP", "never send your PIN") don't count.
_CRED_ASK_RE = re.compile(rf"(?i)\b(send|share|give|tell|read|provide|confirm|reply (?:back )?with|enter|type|key in|input|submit|"
                          rf"verify|disclose|forward|text|sms|whatsapp|email|repeat|need|require|what'?s|what is)\b"
                          rf"[^.!?\n]{{0,30}}?\b(?:{_CRED_TERMS}|codes?|digits)\b"
                          rf"|\bread (?:it |them )?(?:out|back)\b")
_PAY_ASK_RE = re.compile(rf"(?i)\b(pay|payment|paid|send|buy|purchase|transfer|deposit|top ?up|invest|convert|load|redeem)\b"
                         rf"[^.!?\n]{{0,30}}?\b(?:{_PAY_TERMS})\b"
                         rf"|\b(?:{_PAY_TERMS})\b ?(?:payments?|codes?|pins?|wallet|address|atm|kiosk|machine)\b")
_NEGATION_EN_RE = re.compile(r"(?i)\b(never|not|no one|nobody|without|don'?t|doesn'?t|won'?t|shouldn'?t|cannot|can'?t)\b[^.!?\n]{0,12}$")
# Chinese and Malay put the verb before the noun, Tamil after it.
_CRED_ML = r"密码|验证码|一次性密码|动态密码|银行卡号|卡号|安全码|身份证号|pin码|kata laluan|kod otp|otp|nombor kad|nombor pin|kod pengesahan|butiran bank|kod keselamatan|கடவுச்சொல்|பின் எண்|அட்டை எண்|சரிபார்ப்பு குறியீடு|ஓடிபி|otp"
_PAY_ML = r"礼品卡|点卡|比特币|加密货币|虚拟货币|usdt|西联|kad hadiah|bitcoin|kripto|western union|பரிசு அட்டை|பிட்காயின்"
_ASK_ML_RE = {
    "credentials": re.compile(rf"(?i)(提供|告诉|告知|发送|发给|发我|输入|报给|报出|念|读出|回复|填写|给我)[^，。,.!?！？]{{0,10}}({_CRED_ML})"
                              rf"|({_CRED_ML})[^，。,.!?！？]{{0,10}}(发给|发送|告诉|给我)"
                              rf"|\b(berikan|beri|hantar(kan)?|kongsi(kan)?|beritahu|masukkan|sebut(kan)?|balas dengan)\b[^.!?\n]{{0,25}}({_CRED_ML})"
                              rf"|({_CRED_ML})\S*\s*(\S+\s+){{0,2}}(அனுப்ப|சொல்ல|பகிர|கொடு|தெரிவி|உள்ளிடு)"),
    "payment": re.compile(rf"(?i)(用|支付|付款|购买|买|充值|存入)[^，。,.!?！？]{{0,8}}({_PAY_ML})"
                          rf"|\b(bayar|beli|hantar|pindahkan|guna(kan)?|depositkan)\b[^.!?\n]{{0,25}}({_PAY_ML})"
                          rf"|({_PAY_ML})\S*\s*(\S+\s+){{0,2}}(செலுத்த|வாங்க|அனுப்ப)"),
}
_NEGATION_ML_BEFORE_RE = re.compile(r"(?i)(请勿|勿|不要|别|切勿|绝不|不会|从不|jangan|tidak akan|tak akan|tidak perlu)\s*\S{0,3}\s*$")
_NEGATION_ML_AFTER_RE = re.compile(r"^\S*\s*(வேண்டாம்|மாட்டோம்|மாட்டார்கள்|கூடாது)")
_PRIZE_GREETING_RE = re.compile(r"(?i)^(congratulations|tahniah|வாழ்த்துகள்)$")
# "This is the bank fraud team" or "我是警察" claims to be someone; a bare noun ("the police",
# "our CEO", "customer support") doesn't.
_SELF_ID_RE = re.compile(r"(?i)(\b(this is|i'?m|i am|we are|we'?re|calling (from|on behalf of)|on behalf of|here from|"
                         r"(message|call|notice|alert) from)\b|我是|我们是|这里是|这是|\bsaya (dari|daripada)\b|\bkami (dari|daripada)\b|"
                         r"நான்|நாங்கள்)[^.!?\n。！？]{0,25}$")
# Flags that don't make a bare keyword suspicious on their own
_NOT_CONTEXT = {"urgency", "style", "generic_greeting", "caller_id", "overseas_number"}
BARE_WEIGHT = 0.1
_NEAR = 40          # characters checked before or after a match for a negation or self-introduction


def _asks(kind: str, text: str) -> bool:
    """True if the text asks for a credential ("send us the OTP") or a payment ("pay in bitcoin"), not negated."""
    english = _CRED_ASK_RE if kind == "credentials" else _PAY_ASK_RE
    # Look only a few characters around each match: the negation patterns are anchored there,
    # and slicing the whole text for every match would be quadratic on long input.
    for m in english.finditer(text):
        if not _NEGATION_EN_RE.search(text[max(0, m.start() - _NEAR):m.start()]):
            return True
    for m in _ASK_ML_RE[kind].finditer(text):
        if (not _NEGATION_ML_BEFORE_RE.search(text[max(0, m.start() - _NEAR):m.start()])
                and not _NEGATION_ML_AFTER_RE.search(text[m.end():m.end() + _NEAR])):
            return True
    return False


def _is_bare(cat: str, reason: str, pat: str, ml_key: str | None, text: str) -> bool:
    """True if a text-rule flag rests only on a bare keyword that needs other context to count."""
    if cat == "credentials":
        return not _asks("credentials", text)
    if cat == "payment" and reason.startswith("Requests unusual payment"):
        matches = [m.group(0) for m in re.finditer(pat, text, re.I)]
        strong = [m for m in matches if not re.fullmatch(_PAY_TERMS, m, re.I)]
        ml_strong = re.search(r"保证金|wang pendahuluan|yuran (pendahuluan|pemprosesan)", text, re.I)
        return not (strong or ml_strong or _asks("payment", text))
    if cat == "prize":
        hits = [m.group(0) for m in re.finditer(pat, text, re.I)]
        hits += [m.group(0) for m in re.finditer(ML_TEXT[ml_key], text, re.I)] if ml_key else []
        return all(_PRIZE_GREETING_RE.match(h) for h in hits)
    if cat == "impersonation" and reason.startswith("Claims to be an authority"):
        matches = list(re.finditer(pat, text, re.I))
        matches += list(re.finditer(ML_TEXT[ml_key], text, re.I)) if ml_key else []
        return not any(re.match(r"(?i)(i'?m|i am|this is)\b", m.group(0))
                       or _SELF_ID_RE.search(text[max(0, m.start() - _NEAR):m.start()]) for m in matches)
    return False


# Safety notices in genuine one-time-code and account messages ("Chase will never ask for
# this code", "Do not share this OTP with anyone", "If you didn't request this...").
_SAFETY_RE = re.compile(
    rf"(?i)\bnever (ask|request|call|contact|message|text|sms|email)\w* (you )?(for |to (share|give|send|provide|disclose) )?[^.!?\n]{{0,30}}\b({_CRED_TERMS}|codes?|details)\b"
    rf"|\b(do not|don'?t|never|not to) (share|disclose|give|tell|send|forward|reveal|show)\w* [^.!?\n]{{0,25}}\b({_CRED_TERMS}|codes?)\b"
    rf"|\b(do not|don'?t|never) (share|disclose|give|tell|forward|reveal) (it|this|them) (with|to) (anyone|anybody|others|other people)\b"
    rf"|\bif (you )?(didn'?t|did not|have not|haven'?t) (request|ask for|make|initiate|try)"
    rf"|\bif this (wasn'?t|was not|is not|isn'?t) you\b"
    rf"|({_CRED_ML}|此码)[^。!?！？]{{0,20}}(请勿|切勿|不要|勿)(将)?(其|它)?(告诉|透露|泄露|转发|分享|告知|提供)"
    rf"|(请勿|切勿|不要|勿)(将)?[^，。]{{0,6}}({_CRED_ML})[^，。]{{0,6}}(告诉|透露|泄露|转发|分享|告知|提供)"
    rf"|绝不会[^。]{{0,10}}(索取|要求|询问)|如非本人操作"
    rf"|\bjangan (kongsi|beritahu|dedahkan|berikan|hantar)\w*[^.!?\n]{{0,30}}\b(kod|otp|kata laluan|pin)"
    rf"|\b(kod|otp|kata laluan|pin)\b[^.!?\n]{{0,30}}\bjangan (kongsi|beritahu|dedahkan|berikan)"
    rf"|\b(tidak|tak) akan (sekali-kali )?(meminta|bertanya)|\bjika anda tidak (meminta|membuat)"
    rf"|(யாருடனும்|யாரிடமும்|எவருடனும்)\s*(\S+\s+)?(பகிர|சொல்ல|கொடுக்க)\S*\s*வேண்டாம்|ஒருபோதும் கேட்க மாட்டோம்")


def _apply_safety_notice(flags: list[Flag], text: str, has_links: bool) -> list[Flag]:
    """A safety notice with no link and no request for the code means the message is warning
    you, not asking: drop the credential flag, and the "secrecy" flag that "Do not share"
    would otherwise raise."""
    notices = [m.group(0).lower() for m in _SAFETY_RE.finditer(text)]
    if not notices or has_links or _asks("credentials", text):
        return flags
    return [f for f in flags if f.category != "credentials"
            and not (f.category == "secrecy" and any(f.evidence.lower() in n for n in notices))]


def _settle_bare_flags(flags: list[Flag], bare: set[int], has_links: bool) -> list[Flag]:
    """Keep bare keywords at full weight when the message has a link or another scam signal.
    Otherwise credential and payment words drop to a small weight, and lone prize or
    authority words are removed."""
    if has_links or any(id(f) not in bare and f.category not in _NOT_CONTEXT for f in flags):
        bare.clear()
        return flags
    out = []
    for f in flags:
        if id(f) not in bare:
            out.append(f)
        elif f.category == "credentials":
            out.append(_keep_bare(bare, Flag("credentials", BARE_WEIGHT, "Mentions passwords, codes or card details", f.evidence)))
        elif f.category == "payment":
            out.append(_keep_bare(bare, Flag("payment", BARE_WEIGHT, "Mentions gift cards, crypto or money transfers", f.evidence)))
    bare.intersection_update(id(f) for f in out)
    return out


def _keep_bare(bare: set[int], flag: Flag) -> Flag:
    bare.add(id(flag))
    return flag


# Chinese loan-ad promises ("no deposit, no fees", "approved within 30 minutes", "rejected by the bank?").
# Like the English loan-promise rule, they only count inside a loan message.
ZH_LOAN_PROMISE_RE = re.compile(r"(?i:(tiada|tanpa) (deposit|yuran|cagaran|penjamin)|(kelulusan|lulus) dalam (masa )?\d+ (minit|jam)|bank (tolak|tak lulus)|tolak pinjaman)|வைப்புத்தொகை இல்லை|கட்டணம் இல்லை|\d+ நிமிடங்களில் ஒப்புதல்|கடனை நிராகரி|无需(押金|抵押|担保)|免(押金|手续费|抵押)|不收(任何)?(手续费|费用|押金)|零手续费|\d+分钟(内)?(完成)?(审批|批核|放款|到账)|(当天|即日|即时)(审批|放款|到账)|银行(贷款)?(遭拒|被拒|拒绝|批不下)|黑户(也)?(可|能)贷")


def _has_topic(text: str, topic: str) -> bool:
    return any(re.search(pat, text, re.I) for tp, _w, pat in TOPIC_RULES + ML_TOPIC_RULES if tp == topic)


def _spaced(t: str) -> str:
    """Undo run-together text ("NoDepositNoFee", "OnlyRate1.11%", "86739756Wilson") that is
    used to dodge filters, so the normal rules can read it."""
    t = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", t)
    t = re.sub(r"(?<=[A-Za-z]{3})(?=\d)", " ", t)
    return re.sub(r"(?<=\d{5})(?=[A-Za-z])", " ", t)


PAY_AMOUNT_RE = re.compile(r"(?i)(earn|make|income|salary|paid?|get|receive)[^\n]{0,25}?(?:s?\$|sgd|rm|usd)?\s?(\d[\d,]*)\s?(k?)\s*(?:sgd|usd|rm|dollars?|bucks)?\s*(?:/|per|an?|each|every)\s*(day|hour|hr|week|wk|month)")
PAY_LIMITS = {"hour": 80, "hr": 80, "day": 300, "week": 1500, "wk": 1500, "month": 8000}   # above these, pay looks too good
LICENSED_CLAIM_RE = re.compile(r"(?i)licen[sc]e(d)? ?money ?lender|licen[sc]ed lender|\blml\b|持牌放贷|pemberi pinjaman berlesen|உரிமம் பெற்ற கடன்")
JOINED_WORDS_RE = re.compile(r"(?<![\w/@.#])(?:[A-Z][a-z]{2,}){3,}(?![\w])")


def _too_high_pay(text: str):
    for m in PAY_AMOUNT_RE.finditer(text):
        amount = float(m.group(2).replace(",", "")) * (1000 if m.group(3) else 1)
        if amount >= PAY_LIMITS[m.group(4).lower()]:
            return m.group(0)
    return None


CHAT_HOSTS = {"wa.me", "api.whatsapp.com", "chat.whatsapp.com", "wasap.my", "wa.link", "t.me", "telegram.me", "line.me"}
COMPANY_RE = re.compile(r"(?i)\b(pte\.? ?ltd|sdn\.? ?bhd|llp|llc|inc\.|ltd\.?|uen ?[:#]? ?\w{8,}|licen[sc]e (no|number|#)|licensed by|registered (company|with))\b")


def _chat_links(urls: list[str]) -> list[tuple[str, str | None]]:
    """Links that open a private chat (WhatsApp, Telegram...), with the phone number inside when there is one."""
    out = []
    for u in urls:
        try:
            p = urlparse(u if re.match(r"(?i)https?://", u) else "http://" + u)
        except ValueError:
            continue
        host = (p.hostname or "").lower()
        if host in CHAT_HOSTS or WHATSAPP_LOOKALIKE.search(host):
            m = re.search(r"phone=(\+?\d+)", p.query) or re.match(r"/\+?(\d{8,15})", re.sub(r"[\s\-().]", "", p.path))
            out.append((u, m.group(1) if m else None))
    return out


def _is_website(u: str) -> bool:
    try:
        host = (urlparse(u if re.match(r"(?i)https?://", u) else "http://" + u).hostname or "").lower()
    except ValueError:
        return False
    return bool(host) and host not in CHAT_HOSTS and not WHATSAPP_LOOKALIKE.search(host)


def _ev(x) -> str:
    return x if isinstance(x, str) else x.group(0)


# ---------------------------------------------------------------------------
# Singapore government impersonation, and social-engineering openers
# (wrong number / romance / investment pitch / "Hi Mum" / boss).
# Official government sites end in .gov.sg and government SMS comes from the "gov.sg" sender ID.
# ---------------------------------------------------------------------------
GOV_AGENCY_RE = re.compile(
    r"(?i:\b(singpass|myinfo|cpf( board)?|iras|inland revenue|immigration (and|&) checkpoints|ministry of (manpower|health|finance|home affairs|education|law)"
    r"|land transport authority|monetary authority|singapore police( force)?|traffic police|singapore customs|singapore courts?|state courts|govtech"
    r"|gov\.sg|government of singapore|singapore government|medisave|medishield|work ?pass|income tax)\b)"
    r"|(?-i:\b(IRAS|CPF|ICA|MOM|HDB|LTA|MAS|SPF|MOH|SCDF|CDC|NDR|CPFB)\b)")
GOV_ACTION_RE = re.compile(r"(?i)\b(payouts?|refunds?|rebates?|grants?|subsid\w*|vouchers?|handouts?|relief|claim|overdue|fines?|penalty|summons|warrant|investigation|suspend\w*|expire\w*|verify|unclaimed|eligible|entitled|allowance|arrears|outstanding|unpaid)\b")
GOV_PAYOUT_RE = re.compile(
    r"(?i)\b(government|govt|gov|sg60|cdc|gst|assurance package|cost[- ]of[- ]living|u-save|silver support|workfare|tax) (payouts?|rebates?|grants?|subsid(y|ies)|vouchers?|handouts?|relief|refunds?|support|package|credits?)\b"
    r"|\b(payouts?|rebates?|refunds?|vouchers?|grants?) (from|by) (the )?(government|iras|cpf|ica|mom|hdb)\b"
    r"|\b(you (are|have been) (eligible|selected|entitled) (for|to)|unclaimed (money|cash|funds|payouts?|refunds?)|claim your (payouts?|refunds?|rebates?|vouchers?|grants?))\b")
GOV_ML_RE = re.compile(r"政府(补贴|津贴|援助|回扣)|退税|公积金局|税务局|新加坡政府|新加坡警察|移民与关卡局|领取(补贴|津贴|退款)|bantuan kerajaan|rebat kerajaan|bayaran balik cukai|lembaga cpf|kerajaan singapura|tuntut (bantuan|rebat|baucar)|அரசு (உதவி|மானியம்)|வரி திருப்பி|சிங்கப்பூர் அரசு", re.I)
GOV_STRONG_TOKENS = {"singpass", "iras", "cpf", "cpfboard", "scdf", "govtech", "myinfo", "sgpass", "govsg"}
GOV_AGENCY_TOKENS = {"mom", "ica", "lta", "hdb", "mas", "moh", "spf", "police", "court", "courts", "immigration", "customs"}
GOV_REGION_TOKENS = {"sg", "singapore", "gov", "govt", "govsg"}
GOV_ACTION_TOKENS = {"refund", "payout", "claim", "voucher", "rebate", "grant", "verify", "login", "update", "fine", "summons"}


def is_official_gov_host(host: str) -> bool:
    host = host.lower().strip(".")
    return host == "gov.sg" or host.endswith(".gov.sg")


def gov_lookalike(host: str) -> bool:
    """True for a site that dresses up as a Singapore government site but is not on .gov.sg."""
    host = host.lower().strip(".")
    if is_official_gov_host(host):
        return False
    tokens = set(re.split(r"[.\-_]", host))
    return bool(
        "gov.sg" in host or re.search(r"gov[-_.]?sg", host)
        or tokens & GOV_STRONG_TOKENS
        or (tokens & GOV_AGENCY_TOKENS and tokens & GOV_REGION_TOKENS)
        or (tokens & GOV_REGION_TOKENS and tokens & GOV_ACTION_TOKENS)
    )


FAMILY_GREET_RE = re.compile(r"(?i)^\W*(hi|hello|hey|dear|hallo)?[\s,]*(mum|mom|mummy|mommy|mama|ma|dad|daddy|papa|pa|son|daughter|grandma|granny|auntie|aunty|uncle|bro|sis)\b")
NEWNUM_RE = re.compile(r"(?i)\b(new (phone )?number|changed (my )?(phone )?number|(lost|dropped|broke|cracked|damaged|spoilt|smashed) (my )?phone|phone (is |got |was )?(broken|stolen|lost|damaged|spoilt|died|dead)|this is my new|saved (my|this) (new )?number)\b")
MONEYASK_RE = re.compile(r"(?i)\b(help me (to )?(pay|transfer|send)|need (some )?money|can you (help|pay|transfer|lend)|please (transfer|send|pay)|(transfer|send|lend) me (some )?(money|cash|\$)|buy (me )?(some )?(gift ?cards?|vouchers?))")
EXPLAIN_LATER_RE = re.compile(r"(?i)(explain later|can'?t (talk|call|speak) now|no time to explain|will tell you later|don'?t call|can'?t pick up)")
FAMILY_ML_RE = re.compile(r"(妈|爸|妈妈|爸爸)[，,]?.{0,15}(新号码|换(了)?号码|手机(坏|丢|掉)了).{0,30}(转|汇|借|钱)|我换(了)?手机号|新号码.{0,20}(转账|汇款|借钱)|(mak|ayah|ibu|bapa|abah)[,]?.{0,30}(nombor baru|telefon (rosak|hilang|jatuh)).{0,40}(wang|pindah|tolong)|(அம்மா|அப்பா).{0,30}(புதிய எண்|தொலைபேசி (உடைந்த|தொலைந்த)).{0,40}(பணம்|அனுப்ப)", re.I)
BOSS_RE = re.compile(r"(?i)(it'?s|this is) your (boss|manager|ceo|director|supervisor)|(i'?m|am) in a meeting.{0,60}(gift ?cards?|vouchers?|transfer|urgent)|\b(ceo|boss|director|manager)\b.{0,60}(gift ?cards?|vouchers?|urgent (task|favou?r|payment|transfer))|need you to (buy|purchase) (some )?(gift ?cards?|vouchers?)")
WRONG_NUMBER_RE = re.compile(
    r"(?i)\bwrong number\b|\b(is|are) (this|you) (?-i:[A-Z][a-z]+)\s?\?|\bsorry,? (i think )?(i )?(have|got|texted|messaged|dialled|dialed) (the )?wrong (number|person|chat|contact|recipient)\b|\bdid i (text|message|call) the wrong (number|person)\b"
    r"|打错(了)?(电话|号码)?|发错(了)?(信息|号码)?|salah nombor|தவறான எண்")
INVEST_PITCH_RE = re.compile(
    r"(?i)\b(i|we) (make|earn|made|earned) (a )?(profit|money|income)s? (every ?day|daily|weekly|monthly)\b"
    r"|\b(show|teach|help|guide) you (how )?(to )?(make|earn|invest|trade)\b|\b(my|our) (uncle|aunt|auntie|teacher|mentor|friend|boss) (is|works as) an? (analyst|trader|investor)\b"
    r"|\b(profit|profits) every ?day\b|\bdaily profits?\b|\b(crypto|forex|gold|stock) (trading|signals|investment)\b|\b(trading|investment) platform\b"
    r"|我是(投资人|基金经理|分析师)|每天(都)?赚|带你(赚钱|投资)|教你(赚钱|炒股|投资)|saya (seorang )?pelabur|untung setiap hari|நான் ஒரு முதலீட்டாளர்|தினமும் லாபம்")
ROMANCE_RE = re.compile(
    r"(?i)\byou seem (nice|sweet|kind|lovely|interesting|friendly|like a (good|nice) person)\b|\bnice to meet you\b|\blet'?s (be )?(friends|chat|talk|get to know)\b|\bcan we (be )?(friends|chat|talk)\b"
    r"|\bwhere (are|r) you from\b|\bi('m| am) (a )?(widow|widower|divorced|lonely)\b|\b(beautiful|handsome|gorgeous) (photo|picture|smile|profile)\b|\bsweetheart\b"
    r"|\bsend (me )?(your|a) (photo|picture|selfie)\b|\b(military|soldier|doctor|engineer|oil rig) (overseas|abroad)\b"
    r"|你(看起来|好像)(很)?(好|善良|友善)|交个朋友|我很孤独|awak nampak (baik|manis)|jadi kawan|saya kesepian|நீங்கள் நல்லவர்|நண்பர்களாக")


INVESTOR_ID_RE = re.compile(r"(?i)\bi('m| am) an? (investor|trader|fund manager|analyst|crypto trader|forex trader)\b")
PROFIT_WORDS_RE = re.compile(r"(?i)\b(profits?|returns?|earn|make money|income)\b")
CLAIM_VERB_RE = re.compile(r"(?i)\b(claim|click|register|verify|confirm|log ?in|apply now|eligible|entitled|selected|expires?|before \d)\b")


def _social_engineering_flags(raw_text: str, full: str, urls: list[str], body_phones: list[str]) -> list[Flag]:
    """Government impersonation and the 'stranger / family / boss' openers."""
    out: list[Flag] = []
    # --- government
    payout = GOV_PAYOUT_RE.search(full) or GOV_ML_RE.search(full)
    if payout and not (urls or body_phones or CLAIM_VERB_RE.search(full) or GOV_ML_RE.search(full)):
        payout = None            # a news-style mention of a scheme is not a claim request
    agency = GOV_AGENCY_RE.search(full)
    gov_claim = False
    if payout:
        out.append(Flag("gov_impersonation", 0.35, "Offers a government payout, rebate or voucher you must claim", payout.group(0)))
        gov_claim = True
    if agency and (urls or body_phones) and GOV_ACTION_RE.search(full):
        out.append(Flag("gov_impersonation", 0.3, "Claims to be from a Singapore government agency", agency.group(0)))
        gov_claim = True
    if gov_claim:
        outside = [u for u in urls if not _is_gov_url(u)]
        if outside:
            out.append(Flag("link", 0.4, "Claims to be from the government but links to a site that isn't .gov.sg", outside[0]))
    # --- stranger openers
    m = WRONG_NUMBER_RE.search(full)
    if m:
        out.append(Flag("wrong_number", 0.3, "Opens like a 'wrong number' message to start a conversation with a stranger", m.group(0)))
    m = INVEST_PITCH_RE.search(full)
    if not m:
        ident = INVESTOR_ID_RE.search(full)
        if ident and (PROFIT_WORDS_RE.search(full) or WRONG_NUMBER_RE.search(full) or ROMANCE_RE.search(full)):
            m = ident
    if m:
        out.append(Flag("too_good", 0.35, "Stranger offers to show you how to profit from investing", m.group(0)))
    m = ROMANCE_RE.search(full)
    if m:
        out.append(Flag("romance", 0.2, "Stranger builds quick friendliness or closeness (romance-scam pattern)", m.group(0)))
    # --- family / boss impersonation
    fam = FAMILY_GREET_RE.search(raw_text[:60])
    newnum, money, later = NEWNUM_RE.search(full), MONEYASK_RE.search(full), EXPLAIN_LATER_RE.search(full)
    fam_ml = FAMILY_ML_RE.search(full)
    if (newnum and money) or fam_ml:
        out.append(Flag("family_impersonation", 0.7, "Pretends to be a family member on a new number and asks for money", (newnum or fam_ml or money).group(0)))
    elif fam and money:
        out.append(Flag("family_impersonation", 0.45, "Pretends to be a family member on a new number and asks for money", money.group(0)))
    elif fam and newnum and later:
        out.append(Flag("family_impersonation", 0.4, "Pretends to be a family member on a new number and asks for money", newnum.group(0)))
    m = BOSS_RE.search(full)
    if m:
        out.append(Flag("impersonation", 0.5, "Pretends to be a boss or colleague and asks for urgent payments or gift cards", m.group(0)))
    return out


def _is_gov_url(u: str) -> bool:
    try:
        host = (urlparse(u if re.match(r"(?i)https?://", u) else "http://" + u).hostname or "")
    except ValueError:
        return False
    return is_official_gov_host(host)


def _sale_match(full: str):
    return re.search(SALE_INTENT, full, re.I) or re.search(SALE_INTENT_ML, full, re.I)


def analyze(text: str = "", sender: str = "", subject: str = "", channel: str = "message") -> dict:
    full = f"{subject}\n{text}".strip()
    raw_full = full
    spoken_raw = _spoken_links(_digit_runs(raw_full))      # links / numbers that were read out loud
    spaced = _spaced(full)
    variant = _asr_fixes(_simplify(_spoken(_spoken_links(_digit_runs(_unleet(spaced))))))
    if variant != full:
        full = f"{full}\n{variant}"     # let every text rule also read the un-glued, un-leeted version
    text_for_phones = _spaced(_spoken_links(_digit_runs(text)))
    flags: list[Flag] = []
    bare: set[int] = set()      # flags that rest on a bare keyword (see _settle_bare_flags)

    # text patterns
    for cat, w, reason, pat in TEXT_RULES:
        m_en = re.search(pat, full, re.I)
        ml_key = _ml_key(cat, reason)
        m = m_en or (_ml_match(ml_key, full) if ml_key else None)
        if m and reason.startswith("Promises guaranteed loan") and not _has_topic(full, "lending"):
            m = None                 # "no fee" / "no deposit" is normal wording outside loan ads
        if m and reason.startswith("Offers bonuses, rebates") and not _has_topic(full, "gambling"):
            m = None
        if m_en and reason.startswith("Claims to be holding") and not HOSTAGE_CONTEXT_RE.search(full):
            m = None                 # "we have your son in the sickroom" is not a hostage demand
        if m_en and reason.startswith("Mentions ransom") and not (HOSTAGE_CONTEXT_RE.search(full) and (MONEY_WORDS_RE.search(full) or any(f.category == "hostage_scam" for f in flags))):
            m = None                 # a chat about a kidnapping in the news is not a scam
        if m:
            if cat == "too_good":    # several different promises make it more suspicious
                hits = {x.group(0).lower() for x in re.finditer(pat, full, re.I)}
                w = min(w + 0.15 * (len(hits) - 1), w + 0.3)
            flags.append(Flag(cat, w, reason, m.group(0)))
            if _is_bare(cat, reason, pat, ml_key, full):
                bare.add(id(flags[-1]))

    # too good to be true: Chinese / Malay / Tamil fallback, and unrealistic pay amounts
    if not any(f.category == "too_good" for f in flags):
        hits = {x.group(0).lower() for x in re.finditer(ML_TEXT["too_good_ml"], full, re.I)}
        if hits:
            flags.append(Flag("too_good", min(0.3 + 0.15 * (len(hits) - 1), 0.6),
                              "Too-good-to-be-true job or investment offer", sorted(hits)[0]))
    if not any(f.reason.startswith("Promises guaranteed loan") for f in flags) and _has_topic(full, "lending"):
        hits = {x.group(0) for x in ZH_LOAN_PROMISE_RE.finditer(full)}
        if hits:
            flags.append(Flag("too_good", min(0.3 + 0.15 * (len(hits) - 1), 0.6),
                              "Promises guaranteed loan approval with no fees or checks", sorted(hits)[0]))
    pay = _too_high_pay(full)
    if pay:
        flags.append(Flag("too_good", 0.4, "Offers unusually high pay for little work", pay))

    # shouting / punctuation
    letters = [c for c in full if c.isalpha()]
    if len(letters) > 20 and sum(c.isupper() for c in letters) / len(letters) > 0.5:
        flags.append(Flag("style", 0.15, "Excessive capital letters", "ALL CAPS"))
    if re.search(r"[!?]{3,}", full):
        flags.append(Flag("style", 0.1, "Excessive punctuation", "!!!"))

    # URLs
    urls = []
    no_emails = EMAIL_RE.sub(lambda m: " " * len(m.group(0)), spoken_raw)
    for m in URL_RE.finditer(no_emails):
        urls.append(m.group(1).rstrip(".,;"))
    urls = list(dict.fromkeys(urls))
    for u in urls:
        flags.extend(analyze_url(u))

    # phone numbers in body ("call us at ...")
    body_phones = [m.group(1) for m in PHONE_RE.finditer(text_for_phones) if len(re.sub(r"\D", "", m.group(1))) >= 8]
    if body_phones and (re.search(r"\b(call|text|whatsapp|contact|dial)\b", full, re.I) or re.search(CALLBACK_WORDS_ML, full, re.I)) and any(
            f.category in {"threat", "urgency", "credentials", "impersonation"} and id(f) not in bare for f in flags):
        flags.append(Flag("callback", 0.25, "Urges you to call/text a number in an alarming message", body_phones[0]))

    # numbers in the message body or inside wa.me / wasap.my links
    chat_links = _chat_links(urls)
    for p_ in body_phones:
        if phone_origin(p_) == "foreign":
            flags.append(Flag("overseas_number", 0.2, "Overseas number (not a Singapore +65 number)", p_))
            break
    else:
        for u, num in chat_links:
            if num and phone_origin(num, True) == "foreign":
                flags.append(Flag("overseas_number", 0.2, "Overseas number (not a Singapore +65 number)", u))
                break

    # sender
    sender = sender.strip()
    if sender:
        if "@" in sender:
            brands = {b for b in BRANDS if re.search(rf"\b{b}\b", full, re.I)}
            flags.extend(analyze_email_sender(sender, brands))
        else:
            flags.extend(analyze_phone(sender))

    # joined-up words ("NoDepositNoFee") used to dodge filters
    m = JOINED_WORDS_RE.search(URL_RE.sub(" ", EMAIL_RE.sub(" ", raw_full)))
    if m:
        flags.append(Flag("obfuscation", 0.15, "Words run together without spaces to dodge spam filters", m.group(0)))

    # ad that pushes you into a private chat app
    chat_cue = CHAT_PUSH_RE.search(full) or (chat_links[0][0] if chat_links else None)
    if chat_cue:
        flags.append(Flag("chat_push", 0.1, "Pushes you to continue in a private chat app", _ev(chat_cue)))

    # obfuscated spelling (digits swapped for letters), ignoring links and emails
    plain = URL_RE.sub(" ", no_emails)
    m = OBFUSCATED_RE.search(plain)
    if m:
        flags.append(Flag("obfuscation", 0.2, "Digits used in place of letters to dodge spam filters", m.group(0)))

    # promotional wording
    promo_hits = [m.group(0) for pat in PROMO_RULES if (m := re.search(pat, full, re.I))]
    # Chinese/Malay/Tamil lists hold many terms per pattern, so count each distinct term
    for pat in PROMO_ML:
        for m in re.finditer(pat, full, re.I):
            if m.group(0).lower() not in {h.lower() for h in promo_hits}:
                promo_hits.append(m.group(0))
    shouting = any(f.category == "style" for f in flags)
    if promo_hits:
        flags.append(Flag("promo", 0.15, "Promotional / marketing wording", promo_hits[0]))

    # risky topics -> content warnings (+ score for most)
    topic_hits: dict[str, tuple[float, str]] = {}
    for topic, w, pat in TOPIC_RULES + ML_TOPIC_RULES:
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

    # "licensed moneylender" claims: licensed lenders in Singapore may not advertise by SMS or chat apps
    claim = LICENSED_CLAIM_RE.search(full)
    if claim and "lending" in topic_hits:
        flags.append(Flag("impersonation", 0.25,
                          "Claims to be a licensed moneylender, but licensed moneylenders may not advertise by SMS or chat apps",
                          claim.group(0)))

    # promotional / sales wording on top of a risky topic scores higher than a plain mention
    promo_like = _sale_match(full) or (promo_hits and promo_hits[0]) or chat_cue
    promo_topics = topic_hits.keys() & {"gambling", "lending", "adult", "substances"}
    if promo_like and promo_topics:
        ev = _ev(promo_like)
        # promoting gambling is an offence in Singapore, so it weighs more than the other topics
        flags.append(Flag("topic_promotion", 0.35 if "gambling" in promo_topics else 0.2,
                          "Promotes or sells a risky product or service", ev))

    # offering / soliciting banned or illegal goods is treated as more serious than a mention
    sale = _sale_match(full) or chat_cue
    if topic_hits.keys() & {"illegal", "vapes", "counterfeit"} and sale:
        flags.append(Flag("illegal_sale", 0.6, "Offers or seeks to sell illegal or banned goods", _ev(sale)))

    # government impersonation + stranger / family / boss openers
    flags.extend(_social_engineering_flags(text, full, urls, body_phones))

    # a business-style offer that only gives a personal WhatsApp / mobile number: no company, licence or website
    risky_offer = bool(promo_hits) or bool(topic_hits.keys() & {"gambling", "lending", "counterfeit", "illegal", "vapes", "adult"})
    personal_phone = any(phone_origin(p_) == "foreign" or re.sub(r"\D", "", p_)[-8:][:1] in {"8", "9"} for p_ in body_phones)
    off_platform = chat_cue or personal_phone
    if risky_offer and off_platform and not any(_is_website(u) for u in urls) and not COMPANY_RE.search(raw_full):
        flags.append(Flag("unverified_business", 0.25,
                          "Offers a service but only gives a personal WhatsApp or phone contact, with no company name, licence or website",
                          _ev(chat_cue) if chat_cue else body_phones[0]))

    flags = _apply_safety_notice(flags, full, bool(urls))
    flags = _settle_bare_flags(flags, bare, bool(urls))

    score = round(combine([f.weight for f in flags]) * 100)
    label = tier = tier_for(score)
    scam_signals = {"credentials", "threat", "payment", "link", "sender", "callback", "prize",
                    "delivery", "caller_id", "impersonation", "action"}
    cats_now = {f.category for f in flags}
    if "illegal_sale" in cats_now and not (scam_signals & cats_now):
        label = "harmful"      # illegal / banned goods, not a classic scam
    elif label != "likely_scam" and "too_good" not in cats_now and (len(promo_hits) >= 2 or (promo_hits and shouting)):
        label = "spam"         # promotional but not clearly a scam
    flags.sort(key=lambda f: f.weight, reverse=True)
    return {
        "score": score,
        "label": label,
        "tier": tier,
        "flags": [f.to_dict() for f in flags],
        "urls": urls,
        "phones": body_phones,
        "warnings": warnings,
        "topics": sorted(topic_hits),
        "promo_hits": promo_hits,
        "advice_ids": (aids := _advice_ids(label, flags, sorted(topic_hits))),
        "advice": [ADVICE[i] for i in aids],
    }


ADVICE = {
    "no_flags": "No obvious red flags, but stay cautious with unexpected requests.",
    "link": "Do not click the links. Type the company's official address into your browser instead.",
    "credentials": "Never share passwords, OTPs, PINs or card details by message or phone.",
    "payment": "Legitimate organisations don't ask for gift cards, crypto or wire transfers.",
    "callback": "Don't call back numbers given in the message. Use the official number on the company's website or your card.",
    "lending_sg": "Singapore: licensed moneylenders can't solicit loans by SMS, calls or messaging apps. Check the Ministry of Law's list of licensed moneylenders, never pay fees upfront, and report unlicensed moneylending to the Singapore Police Force.",
    "gambling_sg": "Singapore: only licensed operators may offer gambling. Joining unlicensed online gambling sites is an offence.",
    "too_good": "If an offer sounds too good to be true, it probably is. Real jobs don't pay hundreds a day for a few hours, and no investment can guarantee returns. Never pay a fee to get a job, loan or investment.",
    "unverified_business": "Be careful with businesses that only give a personal WhatsApp or phone number. A real company shows its registered name, licence or UEN and a website. Check it on ACRA (and the licensed lists for loans and gambling) before sending money or details.",
    "hostage": "Stay calm and hang up. Call your family member directly on their own number, or someone who is with them, to check they are safe. Never send money or give bank details to a caller who says they are holding someone, and do not stay on the line or reply. Block and report the number. In real danger, call the police on 999, and call the ScamShield helpline 1799 if you are unsure.",
    "risky_topic": "Treat offers involving gambling, loans, adult content or illegal activity with extra caution. Never pay fees up front or send personal photos.",
    "harmful_1": "Don't reply, buy or share this. Selling or buying banned or counterfeit items such as vapes, drugs or fake branded goods is illegal in many places, including Singapore, and offers like this can be traps or lead to prosecution.",
    "harmful_2": "Report it to your local authority (in Singapore, the Health Sciences Authority for vapes, or the police).",
    "spam": "This looks like promotional spam. If you didn't ask for it, don't click or reply, and check any company is genuinely licensed before sharing details. Block the sender and delete it.",
    "obfuscation": "Odd spellings like L0CAL are used to slip past spam filters. Honest businesses rarely write this way.",
    "report": "Call the ScamShield helpline 1799 to check, report it through the ScamShield app or to the police, then delete it.",
    "gov": "Singapore government agencies send SMS only from the 'gov.sg' sender ID, never ask you to reply or open a link that isn't .gov.sg, and never ask for your Singpass, OTP or bank details or a money transfer. Check with the agency through its official website, or call the ScamShield helpline 1799.",
    "family": "Verify before you send money: call the person on their old number, or ask a question only they can answer. Be wary of any 'new number' message that asks for money, especially if they say they can't talk.",
    "stranger": "Don't keep chatting with strangers who message you out of the blue and steer the talk to investing or money. Never invest through a platform or link a stranger gives you, and never send money to someone you haven't met.",
}


def _advice_ids(label: str, flags: list[Flag], topics: list[str] | None = None) -> list[str]:
    cats = {f.category for f in flags}
    topics = topics or []
    if label == "low_risk" and not flags:
        return ["no_flags"]
    ids = []
    if "hostage_scam" in cats:
        ids.append("hostage")
    if "link" in cats:
        ids.append("link")
    if "credentials" in cats:
        ids.append("credentials")
    if "payment" in cats:
        ids.append("payment")
    if cats & {"caller_id", "callback", "sender", "overseas_number"}:
        ids.append("callback")
    if "gov_impersonation" in cats:
        ids.append("gov")
    if "family_impersonation" in cats:
        ids.append("family")
    if cats & {"wrong_number", "romance"} or any(f.reason.startswith("Stranger offers") for f in flags):
        ids.append("stranger")
    if "too_good" in cats:
        ids.append("too_good")
    if "unverified_business" in cats:
        ids.append("unverified_business")
    if "lending" in topics:
        ids.append("lending_sg")
    if "gambling" in topics:
        ids.append("gambling_sg")
    if "risky_topic" in cats:
        ids.append("risky_topic")
    if label == "harmful":
        return ids + ["harmful_1", "harmful_2"]
    if label == "spam":
        return ids + ["spam"]
    if "obfuscation" in cats:
        ids.append("obfuscation")
    if label != "low_risk":
        ids.append("report")
    return ids
