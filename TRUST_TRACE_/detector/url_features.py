from difflib import SequenceMatcher
import math
import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq",
    "buzz", "club", "online", "site", "icu", "vip", "win"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "buff.ly", "ow.ly", "cutt.ly", "rb.gy", "shorturl.at"
}

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account", "bank",
    "kyc", "upi", "wallet", "bonus", "free", "claim", "confirm", "password"
]

PROTECTED_BRAND_BASES = [
    "amazon", "flipkart", "onlinesbi", "hdfcbank", "icicibank",
    "axisbank", "paytm", "phonepe", "incometax", "uidai", "irctc", "indiapost"
]

OFFICIAL_DOMAINS = {
    "amazon.in", "amazon.com", "flipkart.com", "sbi.co.in", "onlinesbi.sbi",
    "hdfcbank.com", "icicibank.com", "axisbank.com", "paytm.com", "phonepe.com",
    "incometax.gov.in", "uidai.gov.in", "irctc.co.in", "indiapost.gov.in"
}


def _shannon_entropy(text):
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def normalize_url(raw_url):
    url = str(raw_url).strip()
    if not url:
        return "http://invalid.local"
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


def extract_url_features(raw_url):
    url = normalize_url(raw_url)
    parsed = urlparse(url)

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    host = netloc.split(":")[0]
    clean_host = host.removeprefix("www.")
    path = parsed.path.lower()
    query = parsed.query.lower()

    has_ip = 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else 0
    is_https = 1 if scheme == "https" else 0
    url_length = len(url)
    host_length = len(host)
    path_length = len(path)
    query_length = len(query)

    dot_count = url.count(".")
    hyphen_count = url.count("-")
    at_count = url.count("@")
    question_count = url.count("?")
    equal_count = url.count("=")
    slash_count = url.count("/")
    digit_count = sum(ch.isdigit() for ch in url)

    host_parts = [p for p in host.split(".") if p]
    subdomain_count = max(0, len(host_parts) - 2)
    tld = host_parts[-1] if host_parts else ""
    suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0
    is_shortener = 1 if any(s in host for s in URL_SHORTENERS) else 0

    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url.lower())
    url_entropy = round(_shannon_entropy(url), 4)
    host_entropy = round(_shannon_entropy(host), 4)

    # 1 if domain looks like a brand without being an official domain
    base_name = clean_host.split(".")[0] if clean_host else ""
    if clean_host in OFFICIAL_DOMAINS or not base_name:
        is_lookalike_brand = 0
    else:
        max_sim = max(SequenceMatcher(None, base_name, b).ratio() for b in PROTECTED_BRAND_BASES)
        is_lookalike_brand = 1 if max_sim >= 0.80 else 0

    return {
        "has_ip": has_ip,
        "is_https": is_https,
        "url_length": url_length,
        "host_length": host_length,
        "path_length": path_length,
        "query_length": query_length,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "at_count": at_count,
        "question_count": question_count,
        "equal_count": equal_count,
        "slash_count": slash_count,
        "digit_count": digit_count,
        "subdomain_count": subdomain_count,
        "suspicious_tld": suspicious_tld,
        "is_shortener": is_shortener,
        "keyword_hits": keyword_hits,
        "url_entropy": url_entropy,
        "host_entropy": host_entropy,
        "is_lookalike_brand": is_lookalike_brand,
    }


FEATURE_COLUMNS = list(extract_url_features("https://example.com").keys())