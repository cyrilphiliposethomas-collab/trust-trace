from difflib import SequenceMatcher
import os
import re
from urllib.parse import urlparse
import joblib
import pandas as pd

from config import Config
from detector.url_features import FEATURE_COLUMNS, extract_url_features

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".club", ".online", ".site", ".icu", ".vip", ".win"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "buff.ly", "ow.ly", "cutt.ly", "rb.gy", "shorturl.at"
}

OFFICIAL_BRAND_DOMAINS = {
    "amazon.in": "Amazon India",
    "amazon.com": "Amazon",
    "flipkart.com": "Flipkart",
    "sbi.co.in": "State Bank of India (SBI)",
    "onlinesbi.sbi": "SBI NetBanking",
    "hdfcbank.com": "HDFC Bank",
    "icicibank.com": "ICICI Bank",
    "axisbank.com": "Axis Bank",
    "kotak.com": "Kotak Mahindra Bank",
    "paytm.com": "Paytm",
    "phonepe.com": "PhonePe",
    "npci.org.in": "NPCI / UPI",
    "incometax.gov.in": "Income Tax India",
    "uidai.gov.in": "UIDAI / Aadhaar",
    "irctc.co.in": "IRCTC",
    "indiapost.gov.in": "India Post",
    "epfindia.gov.in": "EPFO",
    "bluedart.com": "Blue Dart",
    "delhivery.com": "Delhivery"
}

INDIAN_BRAND_IMPERSONATIONS = [
    "sbi", "hdfc", "icici", "axis", "kotak", "pnb", "bob",
    "paytm", "phonepe", "gpay", "bhim", "upi", "npci",
    "epfo", "uidai", "aadhaar", "pan", "incometax", "irctc",
    "indiapost", "bluedart", "delhivery", "ekart", "flipkart", "amazon"
]

SCAM_KEYWORDS = {
    "Bank / KYC Scam": [
        "kyc", "account blocked", "account suspended", "pan card update",
        "aadhaar link", "netbanking", "yono", "verify account", "dear customer"
    ],
    "UPI / Payment Scam": [
        "upi pin", "collect request", "cashback", "scan qr", "receive money",
        "paytm wallet", "gpay reward", "phonepe gift", "refund processed"
    ],
    "Delivery / Courier Scam": [
        "india post", "parcel", "customs duty", "address incomplete",
        "delivery failed", "track package", "courier", "warehouse"
    ],
    "Fake Job / Task Scam": [
        "part time job", "work from home", "daily earning", "telegram task",
        "like and subscribe", "registration fee", "hr manager", "hiring immediately"
    ],
    "Lottery / Prize Scam": [
        "congratulations", "won lottery", "lucky winner", "kbc",
        "prize money", "claim reward", "jackpot"
    ]
}

_CACHED_RF_MODEL = None
_MODEL_LOADED_ATTEMPTED = False


def get_url_ml_model():
    global _CACHED_RF_MODEL, _MODEL_LOADED_ATTEMPTED
    if _MODEL_LOADED_ATTEMPTED:
        return _CACHED_RF_MODEL

    _MODEL_LOADED_ATTEMPTED = True
    model_path = os.path.join(Config.BASE_DIR, "models", "rf_url_model.pkl")
    if os.path.exists(model_path):
        try:
            _CACHED_RF_MODEL = joblib.load(model_path)
        except Exception:
            _CACHED_RF_MODEL = None
    return _CACHED_RF_MODEL


def predict_url_ml_probability(raw_url):
    model = get_url_ml_model()
    if model is None:
        return None

    feats = extract_url_features(raw_url)
    X_single = pd.DataFrame([feats])[FEATURE_COLUMNS]
    proba = model.predict_proba(X_single)[0]
    phishing_prob = float(proba[1]) if len(proba) > 1 else float(model.predict(X_single)[0])
    return round(phishing_prob * 100.0, 2)


def _edit_distance(s1, s2):
    if len(s1) < len(s2):
        return _edit_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = prev_row[j + 1] + 1
            deletions = curr_row[j] + 1
            substitutions = prev_row[j] + (c1 != c2)
            curr_row.append(min(insertions, deletions, substitutions))
        prev_row = curr_row
    return prev_row[-1]


def detect_typosquatting(clean_domain):
    """Detects lookalike domains (e.g., amazom.in vs amazon.in)."""
    if not clean_domain or clean_domain in OFFICIAL_BRAND_DOMAINS:
        return None

    normalized = (
        clean_domain.replace("0", "o")
        .replace("1", "l")
        .replace("rn", "m")
        .replace("vv", "w")
    )

    best_match = None
    for official_dom, brand_name in OFFICIAL_BRAND_DOMAINS.items():
        if normalized == official_dom:
            return {
                "official_domain": official_dom,
                "brand_name": brand_name,
                "distance": 0,
                "similarity": 99.0,
            }

        target_base = clean_domain.split(".")[0]
        official_base = official_dom.split(".")[0]

        if len(official_base) >= 4:
            dist = _edit_distance(target_base, official_base)
            ratio = SequenceMatcher(None, target_base, official_base).ratio()
            if (
                (dist == 1 and len(official_base) >= 5)
                or (dist == 2 and len(official_base) >= 7)
                or ratio >= 0.82
            ):
                if best_match is None or ratio > best_match["similarity"] / 100.0:
                    best_match = {
                        "official_domain": official_dom,
                        "brand_name": brand_name,
                        "distance": dist,
                        "similarity": round(ratio * 100, 1),
                    }
    return best_match


def classify_risk(score):
    if score >= 65:
        return "High Risk"
    elif score >= 30:
        return "Medium Risk"
    return "Low Risk"


def build_recommendations(risk_level, scam_category):
    recs = [
        "Do not click unverified links or download unknown APK files.",
        "Never share OTPs, UPI PINs, CVV numbers, or net-banking passwords with anyone."
    ]
    if scam_category == "Typosquatting / Brand Impersonation":
        recs.append("Check the spelling of the domain carefully letter-by-letter before entering login credentials or payment details.")
    elif scam_category == "Bank / KYC Scam":
        recs.append("Official Indian banks never ask for KYC updates via SMS links. Visit your bank branch or official app directly.")
    elif scam_category == "UPI / Payment Scam":
        recs.append("Remember: You never need to enter your UPI PIN or scan a QR code to RECEIVE money.")
    elif scam_category == "Delivery / Courier Scam":
        recs.append("Verify tracking numbers only on the official courier website (e.g., indiapost.gov.in).")
    elif scam_category == "Fake Job / Task Scam":
        recs.append("Legitimate employers do not ask for security deposits or prepaid task fees via Telegram/WhatsApp.")

    if risk_level in ("High Risk", "Medium Risk"):
        recs.append("If you suspect fraud, report it on the National Cyber Crime Portal (cybercrime.gov.in) or dial 1930.")
    return recs


def analyze_url(raw_url):
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower().split(":")[0]
    path = parsed.path.lower()
    full_lower = url.lower()
    clean_domain = domain.removeprefix("www.")

    rule_score = 0
    indicators = []
    detected_category = "General Phishing / Suspicious URL"
    typosquat_hit = False

    # 1. Typosquatting / Lookalike Domain Check
    typo_match = detect_typosquatting(clean_domain)
    if typo_match:
        typosquat_hit = True
        rule_score += 75
        detected_category = "Typosquatting / Brand Impersonation"
        indicators.append({
            "type": "Detected Fact",
            "title": f"Typosquatting Alert: Mimics {typo_match['brand_name']} ({typo_match['official_domain']})",
            "detail": (
                f"The domain '{clean_domain}' is {typo_match['similarity']}% similar to the official domain "
                f"'{typo_match['official_domain']}' (edit distance: {typo_match['distance']}). Attackers register lookalike spellings to deceive users."
            )
        })

    # 2. Raw IP Check
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
        rule_score += 35
        indicators.append({
            "type": "Detected Fact",
            "title": "Raw IP Address Used Instead of Domain",
            "detail": f"The URL uses an IP address ({domain}) rather than a registered domain name."
        })

    # 3. URL Shortener Check
    if any(short in domain for short in URL_SHORTENERS):
        rule_score += 25
        indicators.append({
            "type": "Detected Fact",
            "title": "URL Shortener Detected",
            "detail": f"Domain '{domain}' masks the true destination URL before navigation."
        })

    # 4. Suspicious TLD Check
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            rule_score += 20
            indicators.append({
                "type": "Detected Fact",
                "title": f"High-Risk Top-Level Domain ({tld})",
                "detail": f"The extension '{tld}' is frequently abused in disposable phishing campaigns."
            })
            break

    # 5. HTTP vs HTTPS Check
    if parsed.scheme == "http":
        rule_score += 15
        indicators.append({
            "type": "Detected Fact",
            "title": "Unencrypted HTTP Connection",
            "detail": "The website uses plain HTTP rather than HTTPS."
        })
    else:
        indicators.append({
            "type": "Detected Fact",
            "title": "HTTPS Encryption Present (Not a Safety Guarantee)",
            "detail": "HTTPS encrypts traffic in transit, but lookalike and phishing sites also use free SSL certificates."
        })

    # 6. '@' Symbol Obfuscation
    if "@" in full_lower:
        rule_score += 30
        indicators.append({
            "type": "Detected Fact",
            "title": "URL Obfuscation Using '@' Symbol",
            "detail": "Browsers may ignore text before '@' and route to a different host."
        })

    # 7. Subdomain / Hyphen Complexity
    if domain.count("-") >= 3 or domain.count(".") >= 4:
        rule_score += 20
        indicators.append({
            "type": "Rule Heuristic",
            "title": "Excessive Subdomains or Hyphens",
            "detail": f"Domain '{domain}' has complex dot/hyphen structure often used for spoofing."
        })

    # 8. Exact Brand Substring Impersonation
    if not typosquat_hit and clean_domain not in OFFICIAL_BRAND_DOMAINS:
        for brand in INDIAN_BRAND_IMPERSONATIONS:
            if brand in domain or brand in path:
                rule_score += 35
                detected_category = "Brand Impersonation / Phishing"
                indicators.append({
                    "type": "Rule Heuristic",
                    "title": f"Potential Indian Brand Impersonation ('{brand.upper()}')",
                    "detail": f"References '{brand}' on '{clean_domain}', which is not in the verified official domain list."
                })
                break

    # 9. Urgent Action Keywords
    urgent_tokens = ["kyc", "verify", "login", "update", "reward", "claim", "apk", "refund", "blocked"]
    matched_tokens = [tok for tok in urgent_tokens if tok in full_lower]
    if matched_tokens:
        rule_score += min(25, len(matched_tokens) * 10)
        indicators.append({
            "type": "Rule Heuristic",
            "title": "High-Urgency / Action Keywords in URL",
            "detail": f"Matched tokens: {', '.join(matched_tokens)}."
        })

    rule_score = min(100, rule_score)
    ml_prob_pct = predict_url_ml_probability(url)

    # Return 0/100 for verified official domains when no rule red flags triggered
    if clean_domain in OFFICIAL_BRAND_DOMAINS and rule_score == 0:
        if ml_prob_pct is not None:
            indicators.append({
                "type": "ML Prediction",
                "title": f"Random Forest Phishing Probability: {ml_prob_pct}%",
                "detail": (
                    f"Statistical model estimated {ml_prob_pct}% probability, overridden to 0 risk score because "
                    f"'{clean_domain}' is a verified official domain with no rule warnings."
                )
            })
        return {
            "risk_score": 0,
            "risk_level": "Low Risk",
            "scam_category": "Verified Official Domain",
            "indicators": indicators,
            "recommendations": build_recommendations("Low Risk", "Verified Official Domain")
        }

    if ml_prob_pct is not None:
        indicators.append({
            "type": "ML Prediction",
            "title": f"Random Forest Phishing Probability: {ml_prob_pct}%",
            "detail": (
                f"Trained Random Forest model estimated {ml_prob_pct}% likelihood of phishing from structural URL features. "
                "Statistical predictions carry uncertainty and do not constitute legal proof."
            )
        })
        blended_score = round(0.55 * rule_score + 0.45 * ml_prob_pct)
        final_score = max(blended_score, rule_score) if typosquat_hit else blended_score
    else:
        indicators.append({
            "type": "Rule Heuristic",
            "title": "ML Model Not Yet Trained (Rule-Only Mode)",
            "detail": "Run 'python -m detector.train_url_model' with a labeled CSV in datasets/phishing_urls.csv to activate Random Forest scoring."
        })
        final_score = rule_score

    final_score = max(0, min(100, final_score))
    risk_level = classify_risk(final_score)

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "scam_category": detected_category if final_score >= 30 else "No Specific Scam Pattern Detected",
        "indicators": indicators,
        "recommendations": build_recommendations(risk_level, detected_category)
    }


def analyze_message(text):
    content = text.strip()
    lower_text = content.lower()
    score = 0
    indicators = []
    category_scores = {}

    for category, keywords in SCAM_KEYWORDS.items():
        matches = [kw for kw in keywords if kw in lower_text]
        if matches:
            category_scores[category] = len(matches)
            score += min(40, len(matches) * 15)
            indicators.append({
                "type": "Detected Fact",
                "title": f"Matched '{category}' Trigger Phrases",
                "detail": f"Found phrases commonly used in Indian fraud campaigns: {', '.join(matches)}."
            })

    urls = re.findall(
        r"(https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9-]+\.(?:xyz|top|tk|ml|ga|cf|in|com)/[^\s]*)",
        content,
    )
    if urls:
        score += 15
        indicators.append({
            "type": "Detected Fact",
            "title": f"Embedded Link(s) Found ({len(urls)})",
            "detail": f"Message contains external link(s): {', '.join(urls[:3])}."
        })
        url_analysis = analyze_url(urls[0])
        if url_analysis["risk_score"] >= 30:
            score += 25
            indicators.append({
                "type": "Rule Heuristic",
                "title": "Embedded Link Flagged as Suspicious",
                "detail": f"The link '{urls[0]}' scored {url_analysis['risk_score']}/100 in combined inspection."
            })

    urgency_words = [
        "urgent", "immediately", "within 24 hours", "today",
        "suspended", "blocked", "expire", "last warning", "legal action"
    ]
    found_urgency = [w for w in urgency_words if w in lower_text]
    if found_urgency:
        score += 20
        indicators.append({
            "type": "Rule Heuristic",
            "title": "Psychological Urgency / Fear Tactic",
            "detail": f"Uses pressure words ({', '.join(found_urgency)})."
        })

    sensitive_words = ["otp", "pin", "cvv", "password", "pay rs", "fee", "deposit", "qr code", "apk"]
    found_sensitive = [w for w in sensitive_words if w in lower_text]
    if found_sensitive:
        score += 25
        indicators.append({
            "type": "Detected Fact",
            "title": "Request for Credentials, Money, or App Install",
            "detail": f"Mentions sensitive items ({', '.join(found_sensitive)})."
        })

    if category_scores:
        detected_category = max(category_scores, key=category_scores.get)
    else:
        detected_category = "Suspicious Unsolicited Message" if score >= 30 else "No Specific Scam Pattern Detected"

    if not indicators:
        indicators.append({
            "type": "Rule Heuristic",
            "title": "No Known Scam Keywords Detected",
            "detail": "No standard phishing or social engineering triggers matched."
        })

    final_score = min(100, score)
    risk_level = classify_risk(final_score)

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "scam_category": detected_category,
        "indicators": indicators,
        "recommendations": build_recommendations(risk_level, detected_category)
    }