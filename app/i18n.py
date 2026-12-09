"""Translations for the text the server produces (red-flag reasons, content
warnings and advice) in Chinese (zh), Malay (ms) and Tamil (ta).

English is the source language. Anything without a translation falls back to
English, so a missing entry never breaks a result. These translations were
written for a hackathon prototype: please have native speakers review them
before real use.
"""
from __future__ import annotations

import copy
import re

SUPPORTED = ("en", "zh", "ms", "ta")
_IDX = {"zh": 0, "ms": 1, "ta": 2}

# English reason -> (zh, ms, ta)
REASONS: dict[str, tuple[str, str, str]] = {
    "Creates artificial urgency": ("制造紧迫感，催促你立刻行动", "Mencipta rasa terdesak palsu", "போலியான அவசர உணர்வை உருவாக்குகிறது"),
    "Threatens account closure, arrest or legal action": ("以关闭账户、逮捕或法律行动相威胁", "Mengugut penutupan akaun, penangkapan atau tindakan undang-undang", "கணக்கு முடக்கம், கைது அல்லது சட்ட நடவடிக்கை என மிரட்டுகிறது"),
    "Asks for sensitive credentials or personal data": ("索取敏感的登录信息或个人资料", "Meminta maklumat log masuk atau data peribadi yang sensitif", "முக்கியமான உள்நுழைவு விவரங்கள் அல்லது தனிப்பட்ட தரவைக் கேட்கிறது"),
    "Pushes you to click, verify or confirm": ("催促你点击链接、验证或确认", "Mendesak anda untuk klik, sahkan atau akui", "கிளிக் செய்ய, சரிபார்க்க அல்லது உறுதிப்படுத்த வற்புறுத்துகிறது"),
    "Requests unusual payment (gift cards, crypto, wire)": ("要求不寻常的付款方式（礼品卡、加密货币、转账）", "Meminta bayaran luar biasa (kad hadiah, kripto, pemindahan wang)", "வழக்கத்திற்கு மாறான கட்டணம் கோருகிறது (பரிசு அட்டைகள், கிரிப்டோ, பணப் பரிமாற்றம்)"),
    "Mentions passwords, codes or card details": ("提到密码、验证码或银行卡资料", "Menyebut kata laluan, kod atau butiran kad", "கடவுச்சொல், குறியீடு அல்லது அட்டை விவரங்களைக் குறிப்பிடுகிறது"),
    "Mentions gift cards, crypto or money transfers": ("提到礼品卡、加密货币或转账", "Menyebut kad hadiah, kripto atau pemindahan wang", "பரிசு அட்டைகள், கிரிப்டோ அல்லது பணப் பரிமாற்றத்தைக் குறிப்பிடுகிறது"),
    "Prize, lottery or free-money lure": ("以奖品、彩票或免费钱财为诱饵", "Umpan hadiah, loteri atau wang percuma", "பரிசு, லாட்டரி அல்லது இலவசப் பணம் என ஆசை காட்டுகிறது"),
    "Claims to be an authority or company": ("冒充官方机构或公司", "Mendakwa sebagai pihak berkuasa atau syarikat", "அதிகார அமைப்பு அல்லது நிறுவனம் எனக் கூறிக்கொள்கிறது"),
    "Asks you to keep it secret or not tell anyone": ("要求你保密，不要告诉任何人", "Meminta anda merahsiakannya atau tidak memberitahu sesiapa", "ரகசியமாக வைக்கச் சொல்கிறது, யாரிடமும் சொல்ல வேண்டாம் என்கிறது"),
    "Unexpected delivery / customs fee notice": ("意外的包裹派送／关税费用通知", "Notis penghantaran / yuran kastam yang tidak dijangka", "எதிர்பாராத டெலிவரி / சுங்கக் கட்டண அறிவிப்பு"),
    "Too-good-to-be-true job or investment offer": ("好得令人难以置信的工作或投资机会", "Tawaran kerja atau pelaburan yang terlalu baik untuk jadi kenyataan", "நம்ப முடியாத அளவு நல்ல வேலை அல்லது முதலீட்டு வாய்ப்பு"),
    "Typical scam-call phrasing": ("典型的诈骗电话用语", "Frasa lazim panggilan penipuan", "மோசடி அழைப்புகளில் வழக்கமாக வரும் சொற்றொடர்கள்"),
    "Generic greeting instead of your name": ("使用笼统称呼，而不是你的名字", "Ucapan umum dan bukan nama anda", "உங்கள் பெயருக்குப் பதிலாக பொதுவான வணக்கம்"),
    "Excessive capital letters": ("大写字母过多", "Terlalu banyak huruf besar", "அதிக பெரிய எழுத்துகள்"),
    "Excessive punctuation": ("标点符号过多", "Tanda baca berlebihan", "அதிகப்படியான நிறுத்தற்குறிகள்"),
    "Malformed URL": ("格式异常的链接", "URL tidak sah", "தவறான வடிவிலான இணைப்பு"),
    "Link points to a raw IP address": ("链接指向一个IP地址", "Pautan menuju ke alamat IP", "இணைப்பு ஒரு IP முகவரிக்குச் செல்கிறது"),
    "Shortened link hides the real destination": ("短链接隐藏了真实目的地", "Pautan pendek menyembunyikan destinasi sebenar", "சுருக்கப்பட்ட இணைப்பு உண்மையான இடத்தை மறைக்கிறது"),
    "Punycode domain (possible lookalike characters)": ("Punycode 域名（可能使用形似字符）", "Domain Punycode (mungkin aksara menyerupai)", "Punycode டொமைன் (ஒத்த தோற்றமுள்ள எழுத்துகள் இருக்கலாம்)"),
    "URL contains '@' to disguise the real host": ("链接含有“@”，用来掩盖真实网站", "URL mengandungi '@' untuk menyamarkan hos sebenar", "உண்மையான தளத்தை மறைக்க இணைப்பில் '@' உள்ளது"),
    "Excessive subdomains": ("子域名过多", "Terlalu banyak subdomain", "அதிகமான துணை டொமைன்கள்"),
    "Many hyphens in domain": ("域名中连字符过多", "Terlalu banyak sempang dalam domain", "டொமைனில் அதிகமான இணைப்புக்குறிகள்"),
    "Link is not encrypted (http)": ("链接未加密（http）", "Pautan tidak disulitkan (http)", "இணைப்பு குறியாக்கம் செய்யப்படவில்லை (http)"),
    "Caller ID is hidden or unknown": ("来电显示被隐藏或未知", "ID pemanggil disembunyikan atau tidak diketahui", "அழைப்பாளர் ஐடி மறைக்கப்பட்டுள்ளது அல்லது தெரியவில்லை"),
    "Short-code sender (often used for bulk spam)": ("短号码发送者（常用于群发垃圾信息）", "Penghantar kod pendek (sering digunakan untuk spam pukal)", "குறுகிய எண் அனுப்புநர் (பெரும்பாலும் வெகுஜன ஸ்பாமிற்குப் பயன்படுகிறது)"),
    "Prefix commonly tied to 'one-ring' / callback premium-rate scams": ("该号码前缀常见于“响一声”／回拨高额收费诈骗", "Awalan yang sering dikaitkan dengan penipuan 'sekali deringan' / panggilan balik kadar premium", "'ஒரு ரிங்' / திரும்ப அழைக்கும் அதிகக் கட்டண மோசடிகளுடன் தொடர்புடைய எண் முன்னொட்டு"),
    "Number looks fake (repeating digits)": ("号码看起来是假的（数字重复）", "Nombor kelihatan palsu (digit berulang)", "எண் போலியாகத் தெரிகிறது (திரும்பத் திரும்ப வரும் இலக்கங்கள்)"),
    "Unusually long number": ("号码长度异常", "Nombor luar biasa panjang", "வழக்கத்திற்கு மாறாக நீண்ட எண்"),
    "Number from a region often used in scam call campaigns": ("号码来自常被用于诈骗电话的地区", "Nombor dari rantau yang sering digunakan dalam kempen panggilan penipuan", "மோசடி அழைப்புகளுக்கு அடிக்கடி பயன்படுத்தப்படும் பகுதியிலிருந்து வந்த எண்"),
    "Urges you to call/text a number in an alarming message": ("在令人恐慌的信息中催你拨打／发信息到某个号码", "Mendesak anda menelefon/menghantar mesej ke nombor dalam mesej yang menakutkan", "அச்சமூட்டும் செய்தியில் ஒரு எண்ணை அழைக்க/செய்தி அனுப்ப வற்புறுத்துகிறது"),
    "Digits used in place of letters to dodge spam filters": ("用数字代替字母以躲避垃圾信息过滤", "Digit digunakan menggantikan huruf untuk mengelak penapis spam", "ஸ்பாம் வடிகட்டிகளைத் தவிர்க்க எழுத்துகளுக்குப் பதிலாக எண்கள் பயன்படுத்தப்பட்டுள்ளன"),
    "Link opens a WhatsApp chat through a third-party site, not an official WhatsApp address": ("该链接通过第三方网站打开WhatsApp聊天，并非WhatsApp官方网址", "Pautan membuka sembang WhatsApp melalui laman pihak ketiga, bukan alamat rasmi WhatsApp", "இணைப்பு அதிகாரப்பூர்வ WhatsApp முகவரி அல்ல; மூன்றாம் தரப்பு தளம் வழியாக WhatsApp அரட்டையைத் திறக்கிறது"),
    "Pushes you to continue in a private chat app": ("引导你转到私人聊天应用程序继续沟通", "Mendesak anda meneruskan dalam aplikasi sembang peribadi", "தனிப்பட்ட அரட்டைச் செயலியில் தொடரும்படி வற்புறுத்துகிறது"),
    "Easy-money or no-experience job wording": ("使用“轻松赚钱”或“无需经验”的招揽用语", "Perkataan kerja 'duit mudah' atau 'tanpa pengalaman'", "'எளிதான பணம்' அல்லது 'அனுபவம் தேவையில்லை' என்ற வேலைச் சொற்கள்"),
    "Offers unusually high pay for little work": ("声称工作量少却薪酬高得不合理", "Menawarkan gaji luar biasa tinggi untuk kerja yang sedikit", "குறைந்த வேலைக்கு நம்ப முடியாத அளவு அதிக சம்பளம் தருவதாகக் கூறுகிறது"),
    "Promises guaranteed or impossible investment returns": ("承诺保证回报或不可能实现的投资收益", "Menjanjikan pulangan pelaburan yang dijamin atau mustahil", "உத்தரவாத அல்லது சாத்தியமற்ற முதலீட்டு வருமானத்தை உறுதியளிக்கிறது"),
    "Promises guaranteed loan approval with no fees or checks": ("承诺保证批核贷款，无需费用或审查", "Menjanjikan kelulusan pinjaman terjamin tanpa yuran atau semakan", "கட்டணம் அல்லது சரிபார்ப்பு இல்லாமல் கடன் ஒப்புதல் உத்தரவாதம் என்கிறது"),
    "Claims to be a licensed moneylender, but licensed moneylenders may not advertise by SMS or chat apps": ("自称持牌放贷人，但持牌放贷人不得通过短信或聊天应用程序刊登广告", "Mendakwa pemberi pinjaman wang berlesen, tetapi pemberi pinjaman berlesen tidak boleh mengiklan melalui SMS atau aplikasi sembang", "உரிமம் பெற்ற கடன் வழங்குநர் எனக் கூறுகிறது, ஆனால் உரிமம் பெற்றவர்கள் SMS அல்லது அரட்டைச் செயலிகளில் விளம்பரம் செய்யக்கூடாது"),
    "Words run together without spaces to dodge spam filters": ("把词语连在一起不加空格，以躲避垃圾信息过滤", "Perkataan digabung tanpa ruang untuk mengelak penapis spam", "ஸ்பாம் வடிகட்டிகளைத் தவிர்க்க சொற்கள் இடைவெளி இல்லாமல் சேர்த்து எழுதப்பட்டுள்ளன"),
    "Overseas number (not a Singapore +65 number)": ("境外号码（不是新加坡+65号码）", "Nombor luar negara (bukan nombor Singapura +65)", "வெளிநாட்டு எண் (சிங்கப்பூர் +65 எண் அல்ல)"),
    "Unrecognised phone number format": ("无法识别的电话号码格式", "Format nombor telefon tidak dikenali", "அடையாளம் காண முடியாத தொலைபேசி எண் வடிவம்"),
    "Offers bonuses, rebates or no-deposit deals typical of illegal gambling sites": ("提供红利、返水或免存款优惠，这是非法赌博网站的典型做法", "Menawarkan bonus, rebat atau tawaran tanpa deposit yang lazim pada laman judi haram", "சட்டவிரோத சூதாட்ட தளங்களில் வழக்கமாகக் காணப்படும் போனஸ், தள்ளுபடி அல்லது வைப்புத்தொகை இல்லாத சலுகைகளை வழங்குகிறது"),
    "Offers a service but only gives a personal WhatsApp or phone contact, with no company name, licence or website": ("提供服务却只留个人WhatsApp或电话，没有公司名称、牌照或网站", "Menawarkan perkhidmatan tetapi hanya memberi WhatsApp atau telefon peribadi, tanpa nama syarikat, lesen atau laman web", "சேவையை வழங்குவதாகக் கூறி, நிறுவனப் பெயர், உரிமம் அல்லது இணையதளம் இல்லாமல் தனிப்பட்ட WhatsApp அல்லது தொலைபேசி எண்ணை மட்டும் தருகிறது"),
    "Domain pretends to be a Singapore government site but isn't a .gov.sg address": ("域名冒充新加坡政府网站，但并非 .gov.sg 地址", "Domain menyamar sebagai laman kerajaan Singapura tetapi bukan alamat .gov.sg", "டொமைன் சிங்கப்பூர் அரசு தளம் போல நடிக்கிறது, ஆனால் .gov.sg முகவரி அல்ல"),
    "Claims to be from a Singapore government agency": ("自称来自新加坡政府机构", "Mendakwa datang daripada agensi kerajaan Singapura", "சிங்கப்பூர் அரசு அமைப்பிலிருந்து வந்ததாகக் கூறிக்கொள்கிறது"),
    "Offers a government payout, rebate or voucher you must claim": ("声称有政府补贴、回扣或礼券，要你去领取", "Menawarkan bayaran, rebat atau baucar kerajaan yang perlu anda tuntut", "நீங்கள் கோர வேண்டிய அரசு உதவித்தொகை, தள்ளுபடி அல்லது வவுச்சரை வழங்குவதாகக் கூறுகிறது"),
    "Claims to be from the government but links to a site that isn't .gov.sg": ("自称来自政府，却链接到并非 .gov.sg 的网站", "Mendakwa daripada kerajaan tetapi memaut ke laman yang bukan .gov.sg", "அரசிலிருந்து வந்ததாகக் கூறி, .gov.sg அல்லாத தளத்திற்கு இணைப்பு தருகிறது"),
    "Opens like a 'wrong number' message to start a conversation with a stranger": ("以“打错电话／发错信息”开场，与陌生人搭讪", "Bermula seperti mesej 'salah nombor' untuk memulakan perbualan dengan orang asing", "அந்நியருடன் உரையாடலைத் தொடங்க 'தவறான எண்' செய்தி போலத் தொடங்குகிறது"),
    "Stranger offers to show you how to profit from investing": ("陌生人表示要教你靠投资赚钱", "Orang asing menawarkan menunjukkan cara mendapat untung melalui pelaburan", "அந்நியர் முதலீட்டில் லாபம் ஈட்டுவது எப்படி என்று காட்டுவதாகக் கூறுகிறார்"),
    "Stranger builds quick friendliness or closeness (romance-scam pattern)": ("陌生人很快就表现得友善亲近（感情诈骗的常见手法）", "Orang asing cepat bersikap mesra atau rapat (corak penipuan cinta)", "அந்நியர் விரைவாக நட்பாக அல்லது நெருக்கமாக நடந்துகொள்கிறார் (காதல் மோசடி முறை)"),
    "Pretends to be a family member on a new number and asks for money": ("冒充家人，说换了新号码并要求转账", "Menyamar sebagai ahli keluarga dengan nombor baharu dan meminta wang", "புதிய எண்ணில் குடும்ப உறுப்பினர் போல நடித்துப் பணம் கேட்கிறது"),
    "Pretends to be a boss or colleague and asks for urgent payments or gift cards": ("冒充上司或同事，要求紧急付款或购买礼品卡", "Menyamar sebagai bos atau rakan sekerja dan meminta bayaran segera atau kad hadiah", "முதலாளி அல்லது சக ஊழியர் போல நடித்து அவசரப் பணம் அல்லது பரிசு அட்டைகள் கேட்கிறது"),
    "Demands payment to unlock, restore or release an account, card or service": ("要求付款才能解锁、恢复或释放账户、银行卡或服务", "Menuntut bayaran untuk membuka kunci, memulihkan atau melepaskan akaun, kad atau perkhidmatan", "கணக்கு, அட்டை அல்லது சேவையைத் திறக்க, மீட்க அல்லது விடுவிக்கப் பணம் செலுத்தக் கோருகிறது"),
    "Asks you to install remote-access software so someone can control your device": ("要求你安装远程控制软件，让对方控制你的设备", "Meminta anda memasang perisian akses jauh supaya seseorang boleh mengawal peranti anda", "யாரோ உங்கள் சாதனத்தைக் கட்டுப்படுத்தும்படி தொலைநிலை அணுகல் மென்பொருளை நிறுவக் கேட்கிறது"),
    "Claims to be holding a family member hostage (fake kidnapping scam)": ("声称绑架了你的家人（假绑架诈骗）", "Mendakwa menahan ahli keluarga anda sebagai tebusan (penipuan penculikan palsu)", "உங்கள் குடும்ப உறுப்பினரைப் பணயக்கைதியாக வைத்திருப்பதாகக் கூறுகிறது (போலி கடத்தல் மோசடி)"),
    "Mentions ransom, hostages or kidnapping": ("提到赎金、人质或绑架", "Menyebut tebusan, tawanan atau penculikan", "மீட்புத்தொகை, பணயக்கைதிகள் அல்லது கடத்தல் பற்றிக் குறிப்பிடுகிறது"),
    "Promotional / marketing wording": ("促销／营销用语", "Perkataan promosi / pemasaran", "விளம்பர / சந்தைப்படுத்தல் சொற்கள்"),
    "Promotes or sells a risky product or service": ("推广或出售有风险的产品或服务", "Mempromosi atau menjual produk atau perkhidmatan berisiko", "ஆபத்தான பொருள் அல்லது சேவையை விளம்பரப்படுத்துகிறது அல்லது விற்கிறது"),
    "Offers or seeks to sell illegal or banned goods": ("提供或寻求出售非法或违禁物品", "Menawarkan atau cuba menjual barangan haram atau yang dilarang", "சட்டவிரோத அல்லது தடைசெய்யப்பட்ட பொருட்களை விற்க முன்வருகிறது அல்லது தேடுகிறது"),
}

# Reasons that contain a variable part: (regex, (zh, ms, ta) templates using {0}, {1})
TEMPLATES = [
    (r"Uses a high-abuse top-level domain \(\.(.+)\)",
     ("使用高风险的顶级域名（.{0}）", "Menggunakan domain peringkat atas berisiko tinggi (.{0})", "அதிக துஷ்பிரயோகம் நடக்கும் டொமைன் முடிவு (.{0}) பயன்படுத்தப்பட்டுள்ளது")),
    (r"Domain imitates '(.+)' but isn't an official .+ domain",
     ("域名冒充“{0}”，但并非{0}的官方域名", "Domain meniru '{0}' tetapi bukan domain rasmi {0}", "டொமைன் '{0}' ஐப் போல நடிக்கிறது, ஆனால் {0} இன் அதிகாரப்பூர்வ டொமைன் அல்ல")),
    (r"Domain looks like a misspelling of '(.+)'",
     ("域名看起来是“{0}”的拼写错误版本", "Domain kelihatan seperti ejaan salah '{0}'", "டொமைன் '{0}' இன் எழுத்துப்பிழை போலத் தெரிகிறது")),
    (r"Claims to be (.+?) but sent from (.+)",
     ("自称{0}，却从{1}发送", "Mendakwa sebagai {0} tetapi dihantar dari {1}", "{0} எனக் கூறுகிறது, ஆனால் {1} மூலம் அனுப்பப்பட்டுள்ளது")),
    (r"Mentions: (.+)",
     ("提到：{0}", "Menyebut: {0}", "குறிப்பிடுகிறது: {0}")),
]
FREE_EMAIL = ("免费邮箱服务", "penyedia e-mel percuma", "இலவச மின்னஞ்சல் சேவை")

# topic id -> (title, message) per language
TOPICS = {
    "gambling": {
        "zh": ("赌博／投注", "在新加坡，只有持牌营运商才能提供赌博服务，参与未经许可的线上赌博属违法行为。赌博信息也常被用来引诱人上当，例如虚假的“稳赢”贴士，并可能导致沉迷。切勿为投注贴士或“保证”赢钱付费。"),
        "ms": ("Perjudian / pertaruhan", "Di Singapura, hanya pengendali berlesen boleh menawarkan perjudian, dan menyertai perjudian dalam talian tanpa lesen adalah satu kesalahan. Mesej perjudian juga digunakan untuk memerangkap orang dalam penipuan, tip 'pasti menang' palsu dan ketagihan. Jangan sekali-kali membayar untuk tip pertaruhan atau kemenangan yang 'dijamin'."),
        "ta": ("சூதாட்டம் / பந்தயம்", "சிங்கப்பூரில் உரிமம் பெற்ற நடத்துநர்கள் மட்டுமே சூதாட்டத்தை வழங்கலாம்; உரிமம் இல்லாத ஆன்லைன் சூதாட்டத்தில் ஈடுபடுவது குற்றம். சூதாட்டச் செய்திகள் மோசடிகள், போலியான 'நிச்சய வெற்றி' குறிப்புகள் மற்றும் அடிமைத்தனத்திற்கு மக்களை இழுக்கவும் பயன்படுத்தப்படுகின்றன. பந்தயக் குறிப்புகளுக்கோ 'உத்தரவாத' வெற்றிகளுக்கோ ஒருபோதும் பணம் செலுத்த வேண்டாம்."),
    },
    "lending": {
        "zh": ("放贷／贷款", "在新加坡，持牌放贷人不得通过短信、电话或WhatsApp、Telegram等通讯应用程序刊登贷款广告或招揽借款人。主动发来的贷款信息很可能来自非持牌放贷人或贷款诈骗。贷款发放前，切勿支付任何费用。"),
        "ms": ("Pemberian pinjaman / pinjaman wang", "Di Singapura, pemberi pinjaman wang berlesen tidak dibenarkan mengiklankan pinjaman atau mendekati peminjam melalui SMS, panggilan atau aplikasi pemesejan seperti WhatsApp dan Telegram. Tawaran pinjaman yang tidak diminta ialah tanda amaran pemberi pinjaman tanpa lesen atau penipuan pinjaman. Jangan sekali-kali membayar yuran sebelum pinjaman dikeluarkan."),
        "ta": ("கடன் வழங்கல் / கடன்கள்", "சிங்கப்பூரில் உரிமம் பெற்ற கடன் வழங்குநர்கள் SMS, அழைப்புகள் அல்லது WhatsApp, Telegram போன்ற செய்தி செயலிகள் மூலம் கடன்களை விளம்பரப்படுத்தவோ கடன் வாங்குவோரை அணுகவோ கூடாது. கேட்காமல் வரும் கடன் சலுகை, உரிமம் இல்லாத கடன் வழங்குநர் அல்லது கடன் மோசடிக்கான எச்சரிக்கை அறிகுறி. கடன் வழங்கப்படுவதற்கு முன் ஒருபோதும் கட்டணம் செலுத்த வேண்டாம்."),
    },
    "illegal": {
        "zh": ("可能涉及非法活动", "此信息提到可能违法的活动，例如毒品、被盗数据、伪造证件或洗钱。参与可能招致法律责任，而这类提议往往是诈骗或圈套。"),
        "ms": ("Kemungkinan aktiviti haram", "Mesej ini menyebut aktiviti yang mungkin haram, seperti dadah, data curi, dokumen palsu atau pengubahan wang haram. Menyertainya boleh mengundang masalah undang-undang, dan tawaran seperti ini sering kali penipuan atau perangkap."),
        "ta": ("சாத்தியமான சட்டவிரோத செயல்", "போதைப்பொருள், திருடப்பட்ட தரவு, போலி ஆவணங்கள் அல்லது பணமோசடி போன்ற சட்டவிரோதமாக இருக்கக்கூடிய செயல்களை இந்தச் செய்தி குறிப்பிடுகிறது. இதில் ஈடுபட்டால் சட்டச் சிக்கல் வரலாம்; இத்தகைய சலுகைகள் பெரும்பாலும் மோசடிகள் அல்லது பொறிகள்."),
    },
    "vapes": {
        "zh": ("电子烟", "电子烟在许多地方被禁止。在新加坡，购买、使用、持有、进口或销售电子烟均属违法，刑罚严厉，有些电子烟还含有依托咪酯等毒品成分。请勿向卖家购买或回复。"),
        "ms": ("Vape / rokok elektronik", "Vape dan rokok elektronik dilarang di banyak tempat. Di Singapura, membeli, menggunakan, memiliki, mengimport atau menjual vape adalah haram dengan hukuman berat, dan sesetengah vape mengandungi dadah seperti etomidate. Jangan beli daripada atau balas penjual."),
        "ta": ("வேப் / மின் சிகரெட்டுகள்", "வேப் மற்றும் மின் சிகரெட்டுகள் பல இடங்களில் தடை செய்யப்பட்டுள்ளன. சிங்கப்பூரில் அவற்றை வாங்குவது, பயன்படுத்துவது, வைத்திருப்பது, இறக்குமதி செய்வது அல்லது விற்பது சட்டவிரோதம்; கடுமையான தண்டனைகள் உண்டு. சில வேப்களில் எட்டோமிடேட் போன்ற போதைப்பொருள்களும் உள்ளன. விற்பனையாளர்களிடம் வாங்கவோ பதிலளிக்கவோ வேண்டாம்."),
    },
    "counterfeit": {
        "zh": ("假冒商品", "在新加坡，销售假冒商品（“高仿”“超A货”“工厂货源”）属违法行为。这类信息也常先收款后不发货，或把你引到私人聊天以免留下记录。请勿付款或提供个人资料。"),
        "ms": ("Barangan tiruan", "Menjual barangan tiruan ('replika', 'super A', 'sumber kilang') ialah satu kesalahan di Singapura. Tawaran seperti ini juga sering mengambil bayaran tetapi tidak menghantar barang, atau membawa anda ke sembang peribadi supaya tiada rekod. Jangan bayar atau kongsi butiran anda."),
        "ta": ("போலிப் பொருட்கள்", "சிங்கப்பூரில் போலிப் பொருட்களை ('replica', 'super A', 'தொழிற்சாலை மூலம்') விற்பது குற்றம். இத்தகைய சலுகைகள் பணத்தை வாங்கிக்கொண்டு பொருளை அனுப்பாமலும் இருக்கலாம், அல்லது பதிவு எதுவும் இருக்கக்கூடாது என்பதற்காக தனிப்பட்ட அரட்டைக்கு அழைக்கலாம். பணம் செலுத்தவோ உங்கள் விவரங்களைப் பகிரவோ வேண்டாம்."),
    },
    "adult": {
        "zh": ("成人内容", "成人内容常被用作诈骗和勒索（性勒索）的诱饵。请勿发送照片或汇款。如果有人威胁要公开你的照片，请停止回复，保留证据并报案。"),
        "ms": ("Kandungan dewasa", "Kandungan dewasa lazim digunakan sebagai umpan untuk penipuan dan pemerasan (sextortion). Jangan hantar gambar atau wang. Jika seseorang mengugut untuk menyebarkan gambar anda, berhenti membalas, simpan bukti dan buat laporan."),
        "ta": ("வயது வந்தோர் உள்ளடக்கம்", "வயது வந்தோர் உள்ளடக்கம் மோசடிகள் மற்றும் மிரட்டிப் பணம் பறிக்கும் (sextortion) செயல்களுக்கு தூண்டிலாகப் பயன்படுத்தப்படுகிறது. புகைப்படங்களையோ பணத்தையோ அனுப்ப வேண்டாம். உங்கள் படங்களைப் பகிர்வதாக யாராவது மிரட்டினால், பதிலளிப்பதை நிறுத்தி, ஆதாரங்களை வைத்துக்கொண்டு புகார் செய்யுங்கள்."),
    },
    "substances": {
        "zh": ("有年龄限制的产品", "提到烟草、酒精或尼古丁。这些产品有年龄限制，主动推销的信息往往是诈骗。"),
        "ms": ("Produk yang dihadkan umur", "Menyebut tembakau, alkohol atau nikotin. Produk ini dihadkan umur, dan tawaran jualan yang tidak diminta sering kali penipuan."),
        "ta": ("வயது வரம்புள்ள பொருட்கள்", "புகையிலை, மது அல்லது நிகோடின் குறிப்பிடப்பட்டுள்ளது. இவை வயது வரம்புள்ள பொருட்கள்; கேட்காமல் வரும் விற்பனை சலுகைகள் பெரும்பாலும் மோசடிகள்."),
    },
    "self_harm": {
        "zh": ("自我伤害／情绪困扰", "此信息提到自我伤害或自杀。你并不孤单。在新加坡，你可以随时拨打新加坡援人协会（SOS）热线1767，或WhatsApp 9151 1767。紧急情况下请拨999，或前往最近的医院急诊部。"),
        "ms": ("Mencederakan diri / tekanan emosi", "Mesej ini menyebut mencederakan diri atau bunuh diri. Anda tidak keseorangan. Di Singapura, anda boleh menghubungi Samaritans of Singapore (SOS) pada bila-bila masa di 1767, atau WhatsApp 9151 1767. Dalam kecemasan, hubungi 999 atau pergi ke jabatan kecemasan hospital terdekat."),
        "ta": ("தற்கொலை எண்ணம் / மன உளைச்சல்", "இந்தச் செய்தி தற்கொலை அல்லது தன்னைத்தானே காயப்படுத்திக்கொள்வதைக் குறிப்பிடுகிறது. நீங்கள் தனியாக இல்லை. சிங்கப்பூரில் எந்த நேரத்திலும் Samaritans of Singapore (SOS) அமைப்பை 1767 என்ற எண்ணில் அழைக்கலாம் அல்லது 9151 1767 என்ற எண்ணுக்கு WhatsApp செய்யலாம். அவசரநிலையில் 999 ஐ அழைக்கவும் அல்லது அருகிலுள்ள மருத்துவமனையின் அவசரப் பிரிவுக்குச் செல்லவும்."),
    },
}

# advice id -> (zh, ms, ta)
ADVICE_TR: dict[str, tuple[str, str, str]] = {
    "no_flags": ("没有明显的可疑迹象，但对意外的请求仍要保持警惕。", "Tiada tanda amaran yang jelas, tetapi tetap berhati-hati dengan permintaan yang tidak dijangka.", "வெளிப்படையான எச்சரிக்கை அறிகுறிகள் இல்லை, ஆனாலும் எதிர்பாராத கோரிக்கைகளில் எச்சரிக்கையாக இருங்கள்."),
    "link": ("不要点击链接。请自行在浏览器中输入公司的官方网址。", "Jangan klik pautan. Taip alamat rasmi syarikat itu sendiri dalam pelayar anda.", "இணைப்புகளைக் கிளிக் செய்ய வேண்டாம். நிறுவனத்தின் அதிகாரப்பூர்வ முகவரியை உங்கள் உலாவியில் நீங்களே தட்டச்சு செய்யுங்கள்."),
    "credentials": ("切勿通过短信或电话透露密码、一次性密码（OTP）、PIN码或银行卡资料。", "Jangan sekali-kali berkongsi kata laluan, OTP, PIN atau butiran kad melalui mesej atau telefon.", "கடவுச்சொற்கள், OTP, PIN அல்லது அட்டை விவரங்களை செய்தி அல்லது தொலைபேசி மூலம் ஒருபோதும் பகிர வேண்டாம்."),
    "payment": ("正规机构不会要求你用礼品卡、加密货币或转账付款。", "Organisasi yang sah tidak meminta kad hadiah, kripto atau pemindahan wang.", "நம்பகமான நிறுவனங்கள் பரிசு அட்டைகள், கிரிப்டோ அல்லது பணப் பரிமாற்றம் கேட்பதில்லை."),
    "callback": ("不要回拨信息中提供的号码。请使用公司网站或银行卡上的官方号码。", "Jangan telefon semula nombor yang diberi dalam mesej. Gunakan nombor rasmi di laman web syarikat atau kad anda.", "செய்தியில் கொடுக்கப்பட்ட எண்களுக்குத் திரும்ப அழைக்க வேண்டாம். நிறுவனத்தின் இணையதளம் அல்லது உங்கள் அட்டையில் உள்ள அதிகாரப்பூர்வ எண்ணைப் பயன்படுத்துங்கள்."),
    "lending_sg": ("新加坡：持牌放贷人不得通过短信、电话或通讯应用程序招揽贷款。请查阅律政部的持牌放贷人名单，切勿预先支付费用，并向新加坡警察部队举报非法放贷。", "Singapura: pemberi pinjaman wang berlesen tidak boleh mendekati orang untuk pinjaman melalui SMS, panggilan atau aplikasi pemesejan. Semak senarai pemberi pinjaman wang berlesen Kementerian Undang-undang, jangan bayar yuran terlebih dahulu, dan laporkan pemberian pinjaman tanpa lesen kepada Polis Singapura.", "சிங்கப்பூர்: உரிமம் பெற்ற கடன் வழங்குநர்கள் SMS, அழைப்புகள் அல்லது செய்தி செயலிகள் மூலம் கடன்களுக்காக அணுகக்கூடாது. சட்ட அமைச்சின் உரிமம் பெற்ற கடன் வழங்குநர் பட்டியலைச் சரிபார்க்கவும், முன்கூட்டியே கட்டணம் செலுத்த வேண்டாம், உரிமமற்ற கடன் வழங்குதலை சிங்கப்பூர் காவல்துறைக்குத் தெரிவிக்கவும்."),
    "gambling_sg": ("新加坡：只有持牌营运商才能提供赌博服务。参与未经许可的线上赌博网站属违法。", "Singapura: hanya pengendali berlesen boleh menawarkan perjudian. Menyertai laman perjudian dalam talian tanpa lesen adalah satu kesalahan.", "சிங்கப்பூர்: உரிமம் பெற்ற நடத்துநர்கள் மட்டுமே சூதாட்டத்தை வழங்கலாம். உரிமமற்ற ஆன்லைன் சூதாட்ட தளங்களில் சேர்வது குற்றம்."),
    "too_good": ("如果一个提议好得令人难以置信，那很可能是骗局。正规工作不会几小时就付几百元，也没有任何投资能保证回报。切勿为获得工作、贷款或投资而先付费。", "Jika sesuatu tawaran kedengaran terlalu baik untuk jadi kenyataan, ia mungkin penipuan. Kerja sebenar tidak membayar ratusan sehari untuk beberapa jam, dan tiada pelaburan yang boleh menjamin pulangan. Jangan sekali-kali membayar yuran untuk mendapatkan kerja, pinjaman atau pelaburan.", "ஒரு சலுகை நம்ப முடியாத அளவு நன்றாகத் தோன்றினால், அது பெரும்பாலும் மோசடிதான். உண்மையான வேலைகள் சில மணி நேரத்துக்கு நூற்றுக்கணக்கில் தருவதில்லை; எந்த முதலீடும் வருமானத்தை உத்தரவாதம் செய்ய முடியாது. வேலை, கடன் அல்லது முதலீடு பெற ஒருபோதும் கட்டணம் செலுத்த வேண்டாம்."),
    "unverified_business": ("对只提供个人WhatsApp或电话号码的商家要小心。正规公司会显示注册名称、牌照或UEN以及网站。汇款或提供资料前，请先在ACRA（以及贷款和赌博的持牌名单）查证。", "Berhati-hati dengan perniagaan yang hanya memberi nombor WhatsApp atau telefon peribadi. Syarikat sebenar menunjukkan nama berdaftar, lesen atau UEN dan laman web. Semak di ACRA (dan senarai berlesen untuk pinjaman dan perjudian) sebelum menghantar wang atau butiran.", "தனிப்பட்ட WhatsApp அல்லது தொலைபேசி எண்ணை மட்டும் தரும் வணிகங்களிடம் எச்சரிக்கையாக இருங்கள். உண்மையான நிறுவனம் தனது பதிவு செய்த பெயர், உரிமம் அல்லது UEN மற்றும் இணையதளத்தைக் காட்டும். பணம் அனுப்பும் முன் அல்லது விவரங்களைத் தரும் முன் ACRA-வில் (மற்றும் கடன், சூதாட்டத்திற்கான உரிமப் பட்டியல்களில்) சரிபாருங்கள்."),
    "hostage": ("保持冷静并挂断电话。直接拨打家人自己的号码，或联系和他们在一起的人，确认他们是否平安。切勿向声称扣押了某人的来电者汇款或透露银行资料，也不要继续通话或回复。屏蔽并举报该号码。如果真的有危险，请拨打警方999；拿不准时可致电ScamShield热线1799。", "Bertenang dan letak telefon. Telefon ahli keluarga anda terus pada nombor mereka sendiri, atau seseorang yang bersama mereka, untuk memastikan mereka selamat. Jangan sekali-kali menghantar wang atau memberi butiran bank kepada pemanggil yang mengaku menahan seseorang, dan jangan kekal dalam talian atau membalas. Sekat dan laporkan nombor itu. Jika benar-benar dalam bahaya, hubungi polis di 999, dan hubungi talian bantuan ScamShield 1799 jika anda ragu-ragu.", "அமைதியாக இருந்து அழைப்பைத் துண்டியுங்கள். உங்கள் குடும்ப உறுப்பினரை அவரது சொந்த எண்ணில், அல்லது அவருடன் இருப்பவரை நேரடியாக அழைத்து அவர்கள் பாதுகாப்பாக இருக்கிறார்களா என்று பாருங்கள். யாரையாவது பிடித்து வைத்திருப்பதாகக் கூறும் அழைப்பாளருக்குப் பணம் அனுப்பவோ வங்கி விவரங்களைத் தரவோ வேண்டாம்; அழைப்பில் தொடரவோ பதிலளிக்கவோ வேண்டாம். அந்த எண்ணைத் தடுத்து புகார் செய்யுங்கள். உண்மையிலேயே ஆபத்து என்றால் காவல்துறையை 999-ல் அழைக்கவும்; உறுதியில்லையெனில் ScamShield உதவி எண் 1799-ஐ அழைக்கவும்."),
    "risky_topic": ("对涉及赌博、贷款、成人内容或非法活动的提议要格外小心。切勿预先付费或发送个人照片。", "Berhati-hati dengan tawaran yang melibatkan perjudian, pinjaman, kandungan dewasa atau aktiviti haram. Jangan bayar yuran terlebih dahulu atau hantar gambar peribadi.", "சூதாட்டம், கடன்கள், வயது வந்தோர் உள்ளடக்கம் அல்லது சட்டவிரோத செயல்கள் தொடர்பான சலுகைகளில் கூடுதல் எச்சரிக்கையாக இருங்கள். முன்கூட்டியே கட்டணம் செலுத்தவோ தனிப்பட்ட புகைப்படங்களை அனுப்பவோ வேண்டாம்."),
    "harmful_1": ("不要回复、购买或转发此信息。买卖电子烟、毒品或假冒名牌商品等违禁或仿冒物品在包括新加坡在内的许多地方都属违法，这类提议可能是圈套，也可能让你被起诉。", "Jangan balas, beli atau kongsi mesej ini. Menjual atau membeli barangan terlarang atau tiruan seperti vape, dadah atau barangan berjenama palsu adalah haram di banyak tempat, termasuk Singapura, dan tawaran seperti ini boleh menjadi perangkap atau membawa kepada pendakwaan.", "இதற்குப் பதிலளிக்கவோ, வாங்கவோ, பகிரவோ வேண்டாம். வேப், போதைப்பொருள் அல்லது போலி பிராண்டட் பொருட்கள் போன்ற தடைசெய்யப்பட்ட அல்லது போலியான பொருட்களை விற்பது அல்லது வாங்குவது சிங்கப்பூர் உட்பட பல இடங்களில் சட்டவிரோதம்; இத்தகைய சலுகைகள் பொறிகளாக இருக்கலாம் அல்லது வழக்குக்கு வழிவகுக்கலாம்."),
    "harmful_2": ("向当地主管部门举报（在新加坡，电子烟可向卫生科学局举报，也可报警）。", "Laporkan kepada pihak berkuasa tempatan anda (di Singapura, Pihak Berkuasa Sains Kesihatan untuk vape, atau polis).", "உள்ளூர் அதிகாரிகளிடம் புகார் செய்யுங்கள் (சிங்கப்பூரில் வேப் தொடர்பாக சுகாதார அறிவியல் ஆணையம் அல்லது காவல்துறை)."),
    "spam": ("这看起来是推销垃圾信息。如果不是你主动要求的，请不要点击或回复，并在提供资料前确认该公司确实持牌。屏蔽发送者并删除信息。", "Ini kelihatan seperti spam promosi. Jika anda tidak memintanya, jangan klik atau balas, dan pastikan syarikat itu benar-benar berlesen sebelum berkongsi butiran. Sekat penghantar dan padam mesej ini.", "இது விளம்பர ஸ்பாம் போலத் தெரிகிறது. நீங்கள் கேட்காமல் வந்தால், கிளிக் செய்யவோ பதிலளிக்கவோ வேண்டாம்; விவரங்களைப் பகிரும் முன் நிறுவனம் உண்மையிலேயே உரிமம் பெற்றதா என்று சரிபார்க்கவும். அனுப்புநரைத் தடுத்து, செய்தியை நீக்கவும்."),
    "obfuscation": ("像“L0CAL”这样的怪异拼写常用来躲避垃圾信息过滤。正规商家很少这样写。", "Ejaan pelik seperti L0CAL digunakan untuk melepasi penapis spam. Perniagaan yang jujur jarang menulis begini.", "L0CAL போன்ற விசித்திரமான எழுத்துக்கூட்டல்கள் ஸ்பாம் வடிகட்டிகளைத் தவிர்க்கப் பயன்படுகின்றன. நேர்மையான வணிகங்கள் இவ்வாறு எழுதுவது அரிது."),
    "report": ("致电ScamShield热线1799查证，通过ScamShield应用程序或向警方举报，然后删除信息。", "Telefon talian bantuan ScamShield 1799 untuk menyemak, laporkan melalui aplikasi ScamShield atau kepada polis, kemudian padam mesej itu.", "சரிபார்க்க ScamShield உதவி எண் 1799-ஐ அழைக்கவும்; ScamShield செயலி மூலம் அல்லது காவல்துறையிடம் புகார் செய்து, பிறகு செய்தியை நீக்கவும்."),
    "gov": ("新加坡政府机构只会使用“gov.sg”发件人ID发送短信，不会要求你回复短信或打开非 .gov.sg 的链接，也绝不会索取你的Singpass、一次性密码（OTP）或银行资料，或要求转账。请通过该机构的官方网站查证，或致电ScamShield热线1799。", "Agensi kerajaan Singapura hanya menghantar SMS menggunakan ID penghantar 'gov.sg', tidak meminta anda membalas atau membuka pautan bukan .gov.sg, dan tidak sekali-kali meminta Singpass, OTP atau butiran bank anda, atau pemindahan wang. Semak melalui laman web rasmi agensi itu, atau telefon talian bantuan ScamShield 1799.", "சிங்கப்பூர் அரசு அமைப்புகள் 'gov.sg' அனுப்புநர் ஐடியிலிருந்து மட்டுமே SMS அனுப்பும்; பதிலளிக்கச் சொல்லாது, .gov.sg அல்லாத இணைப்பைத் திறக்கச் சொல்லாது; உங்கள் Singpass, OTP அல்லது வங்கி விவரங்களையோ பணப் பரிமாற்றத்தையோ ஒருபோதும் கேட்காது. அந்த அமைப்பின் அதிகாரப்பூர்வ இணையதளம் மூலம் சரிபார்க்கவும், அல்லது ScamShield உதவி எண் 1799-ஐ அழைக்கவும்."),
    "family": ("汇款前先核实：打对方原来的号码，或问一个只有本人才能回答的问题。凡是“换了新号码”又要钱的信息，尤其是说不方便通话的，都要提高警惕。", "Sahkan sebelum menghantar wang: telefon orang itu pada nombor lama mereka, atau tanya soalan yang hanya mereka boleh jawab. Berwaspada dengan mesej 'nombor baharu' yang meminta wang, terutamanya jika mereka kata tidak boleh bercakap.", "பணம் அனுப்புவதற்கு முன் உறுதிப்படுத்துங்கள்: அவர்களின் பழைய எண்ணை அழைக்கவும், அல்லது அவர்களுக்கு மட்டுமே தெரிந்த கேள்வியைக் கேளுங்கள். 'புதிய எண்' என்று கூறி பணம் கேட்கும் செய்திகளில், குறிப்பாகப் பேச முடியாது என்றால், எச்சரிக்கையாக இருங்கள்."),
    "stranger": ("不要继续和突然来搭讪、并把话题转到投资或金钱的陌生人聊天。切勿通过陌生人给的平台或链接投资，也不要给素未谋面的人汇款。", "Jangan teruskan berbual dengan orang asing yang tiba-tiba menghubungi anda dan mengalihkan perbualan kepada pelaburan atau wang. Jangan sekali-kali melabur melalui platform atau pautan yang diberi orang asing, dan jangan hantar wang kepada orang yang belum anda temui.", "திடீரென்று தொடர்புகொண்டு உரையாடலை முதலீடு அல்லது பணத்தின் பக்கம் திருப்பும் அந்நியர்களுடன் தொடர்ந்து பேச வேண்டாம். அந்நியர் தரும் தளம் அல்லது இணைப்பு வழியாக ஒருபோதும் முதலீடு செய்ய வேண்டாம்; நேரில் சந்திக்காத ஒருவருக்குப் பணம் அனுப்பவும் வேண்டாம்."),
}


def normalize_lang(lang: str | None) -> str:
    return lang if lang in SUPPORTED else "en"


def _title_lower_map(lang: str) -> dict[str, str]:
    """English lower-cased topic title -> translated title (used by 'Mentions: ...')."""
    from .detector import TOPIC_INFO
    i = _IDX[lang]
    return {TOPIC_INFO[t][0].lower(): TOPICS[t][lang][0] for t in TOPICS if t in TOPIC_INFO}


def translate_reason(reason: str, lang: str) -> str:
    if lang == "en":
        return reason
    i = _IDX[lang]
    if reason in REASONS:
        return REASONS[reason][i]
    for pattern, tpl in TEMPLATES:
        m = re.fullmatch(pattern, reason)
        if m:
            parts = list(m.groups())
            if tpl is TEMPLATES[3][1] and len(parts) > 1 and parts[1] == "free email provider":
                parts[1] = FREE_EMAIL[i]
            if tpl is TEMPLATES[4][1]:
                parts[0] = _title_lower_map(lang).get(parts[0], parts[0])
            return tpl[i].format(*parts)
    return reason


def localize(result: dict, lang: str | None) -> dict:
    """Return a copy of an analysis result with reasons, warnings and advice translated."""
    lang = normalize_lang(lang)
    if lang == "en":
        return result
    out = copy.deepcopy(result)
    i = _IDX[lang]
    for f in out.get("flags", []):
        f["reason"] = translate_reason(f["reason"], lang)
    for w in out.get("warnings", []):
        tr = TOPICS.get(w["topic"], {}).get(lang)
        if tr:
            w["title"], w["message"] = tr
    out["advice"] = [ADVICE_TR[a][i] if a in ADVICE_TR else out["advice"][n]
                     for n, a in enumerate(out.get("advice_ids", []))] or out.get("advice", [])
    return out
