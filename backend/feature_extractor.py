import math
import re
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "bank",
    "paypal",
    "signin",
    "confirm",
    "password",
    "wallet",
    "crypto",
    "free",
    "bonus",
    "limited",
    "support",
    "alert",
    "suspend",
    "billing",
]

BRAND_KEYWORDS = [
    "paypal",
    "google",
    "microsoft",
    "facebook",
    "amazon",
    "apple",
    "netflix",
    "instagram",
    "whatsapp",
    "bank",
]

RISKY_TLDS = [
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".xyz",
    ".top",
]

URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
]


def calculate_entropy(text):
    if not text:
        return 0

    probability = [float(text.count(char)) / len(text) for char in set(text)]
    entropy = -sum([p * math.log(p, 2) for p in probability])

    return round(entropy, 4)


def has_ip_address(hostname):
    if not hostname:
        return 0

    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"
    return 1 if re.match(ip_pattern, hostname) else 0


def normalize_url(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    return url


def extract_url_features(url):
    url = normalize_url(url)
    parsed = urlparse(url)

    hostname = parsed.netloc.lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    full_url = url.lower()

    hostname_parts = hostname.split(".") if hostname else []

    suspicious_keyword_count = sum(
        1 for keyword in SUSPICIOUS_KEYWORDS if keyword in full_url
    )

    brand_keyword_count = sum(
        1 for brand in BRAND_KEYWORDS if brand in full_url
    )

    has_risky_tld = 1 if any(hostname.endswith(tld) for tld in RISKY_TLDS) else 0

    shortener_used = 1 if any(shortener in hostname for shortener in URL_SHORTENERS) else 0

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),

        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_digits": sum(char.isdigit() for char in url),
        "num_parameters": query.count("="),
        "num_special_chars": sum(not char.isalnum() for char in url),

        "num_subdomains": max(len(hostname_parts) - 2, 0),

        "has_https": 1 if parsed.scheme == "https" else 0,
        "has_ip_address": has_ip_address(hostname),
        "has_at_symbol": 1 if "@" in url else 0,
        "has_double_slash_redirect": 1 if "//" in url[8:] else 0,

        "suspicious_keyword_count": suspicious_keyword_count,
        "has_suspicious_keyword": 1 if suspicious_keyword_count > 0 else 0,

        "brand_keyword_count": brand_keyword_count,
        "has_brand_keyword": 1 if brand_keyword_count > 0 else 0,

        "has_risky_tld": has_risky_tld,
        "shortener_used": shortener_used,

        "url_entropy": calculate_entropy(url),
        "hostname_entropy": calculate_entropy(hostname),
        "path_entropy": calculate_entropy(path),
    }

    return features


def generate_reasons(url, features):
    reasons = []

    if features["has_https"] == 0:
        reasons.append("URL does not use HTTPS.")

    if features["has_ip_address"] == 1:
        reasons.append("URL uses an IP address instead of a domain name.")

    if features["has_at_symbol"] == 1:
        reasons.append("URL contains @ symbol, which is suspicious.")

    if features["has_double_slash_redirect"] == 1:
        reasons.append("URL contains double slash redirect pattern.")

    if features["url_length"] > 75:
        reasons.append("URL length is unusually long.")

    if features["num_subdomains"] >= 3:
        reasons.append("URL contains multiple subdomains.")

    if features["has_suspicious_keyword"] == 1:
        reasons.append("URL contains suspicious phishing-related keywords.")

    if features["has_brand_keyword"] == 1:
        reasons.append("URL contains brand-related keywords that may indicate impersonation.")

    if features["has_risky_tld"] == 1:
        reasons.append("URL uses a risky top-level domain.")

    if features["shortener_used"] == 1:
        reasons.append("URL uses a URL shortener.")

    if len(reasons) == 0:
        reasons.append("No major suspicious lexical indicators found.")

    return reasons


def calculate_risk_score(phishing_probability, features):
    risk_score = phishing_probability * 100

    if features["has_ip_address"] == 1:
        risk_score += 10

    if features["has_at_symbol"] == 1:
        risk_score += 10

    if features["has_https"] == 0:
        risk_score += 8

    if features["num_subdomains"] >= 3:
        risk_score += 7

    if features["has_suspicious_keyword"] == 1:
        risk_score += 5

    if features["has_risky_tld"] == 1:
        risk_score += 5

    if features["url_length"] > 75:
        risk_score += 5

    return min(round(risk_score, 2), 100)


def get_risk_level(risk_score):
    if risk_score >= 86:
        return "Critical Phishing"
    elif risk_score >= 61:
        return "High Risk"
    elif risk_score >= 31:
        return "Suspicious"
    else:
        return "Low Risk"