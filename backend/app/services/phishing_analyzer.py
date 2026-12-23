"""Safe static phishing URL analyzer (never visits or executes submitted URLs)."""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "goo.gl",
    "shorturl.at", "ow.ly", "buff.ly", "tiny.cc", "rebrand.ly", "lnkd.in",
    "s.id", "v.gd", "clck.ru", "shorte.st",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "loan", "buzz", "tk", "ml", "ga", "cf", "gq",
    "zip", "mov", "work", "icu", "rest", "support", "surf", "monster", "shop",
    "info", "online", "site", "website", "space", "vip", "club",
}

PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "update", "secure",
    "account", "banking", "kyc", "otp", "refund", "reward", "prize", "bonus",
    "wallet", "password", "unlock", "suspend", "confirm", "billing", "invoice",
    "customs", "police", "cbi", "income-tax", "ebill", "electricity",
}

IMPERSONATED_BRANDS = {
    "sbi", "onlinesbi", "hdfc", "hdfcbank", "icici", "axisbank", "kotak", "pnb",
    "paytm", "phonepe", "gpay", "googlepay", "upi", "npci", "uidai", "aadhaar",
    "incometax", "irctc", "epfo", "indiapost", "amazon", "flipkart", "paypal",
    "microsoft", "apple", "google", "whatsapp", "instagram", "facebook", "netflix",
}

LEGIT_DOMAINS = {
    "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "kotak.com", "pnbindia.in", "paytm.com", "phonepe.com", "pay.google.com",
    "npci.org.in", "uidai.gov.in", "incometax.gov.in", "irctc.co.in", "epfindia.gov.in",
    "indiapost.gov.in", "amazon.in", "amazon.com", "flipkart.com", "paypal.com",
    "microsoft.com", "apple.com", "google.com", "whatsapp.com", "instagram.com",
    "facebook.com", "netflix.com", "cybercrime.gov.in",
}

DANGEROUS_EXTENSIONS = (".apk", ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".zip", ".rar", ".jar")


def _add_warning(warnings: list[dict[str, Any]], code: str, title: str, detail: str, severity: str, points: int) -> int:
    warnings.append({
        "code": code,
        "title": title,
        "detail": detail,
        "severity": severity,
        "points": points,
    })
    return points


def _is_ip(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _base_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    # Handle common two-part ccTLDs (.co.in, .gov.in, .ac.in, .co.uk)
    if parts[-1] in ("in", "uk", "au", "jp") and parts[-2] in ("co", "gov", "ac", "org", "net", "nic"):
        return ".".join(parts[-3:]) if len(parts) >= 3 else host
    return ".".join(parts[-2:])


def analyze_url(raw_url: str) -> dict[str, Any]:
    url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        normalized = "http://" + url
    else:
        normalized = url

    parsed = urlparse(normalized)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or ""
    query = parsed.query or ""
    full_lower = normalized.lower()

    warnings: list[dict[str, Any]] = []
    score = 0

    if not host:
        return {
            "url": url,
            "domain": None,
            "uses_https": False,
            "risk_score": 60,
            "risk_level": "Medium",
            "warnings": [{
                "code": "invalid_url",
                "title": "Malformed URL Structure",
                "detail": "Could not extract a valid hostname from the submitted string.",
                "severity": "medium",
                "points": 60,
            }],
            "recommendations": ["Double-check the URL format before analyzing. Do not open malformed links."],
        }

    uses_https = scheme == "https"
    base = _base_domain(host)

    # Look-alike brand spelling, e.g. paypa1.com or g00gle.com
    label = base.split(".")[0]
    for variant in (label.translate(str.maketrans("01345", "oleas")), label.translate(str.maketrans("01345", "oieas")), label.replace("rn", "m")):
        if variant != label and variant in IMPERSONATED_BRANDS:
            score += _add_warning(
                warnings, "lookalike_domain", "Look-alike Brand Spelling",
                f"'{label}' imitates '{variant}' by swapping similar-looking characters.", "high", 65,
            )
            break

    # 1. Dangerous non-web schemes
    if scheme not in ("http", "https"):
        score += _add_warning(
            warnings, "unusual_scheme", "Non-HTTP Scheme",
            f"Uses '{scheme}://' scheme which may trigger unexpected local actions or obfuscate data.",
            "high", 35,
        )

    # 2. Missing HTTPS
    if not uses_https:
        score += _add_warning(
            warnings, "no_https", "Missing HTTPS Encryption",
            "Connection is not encrypted with HTTPS. Sensitive inputs can be intercepted.",
            "medium", 18,
        )

    # 3. Raw IP address host
    if _is_ip(host):
        score += _add_warning(
            warnings, "ip_host", "IP-Address-Based URL",
            f"Uses numeric IP address '{host}' instead of a registered domain name — strongly associated with phishing.",
            "high", 35,
        )

    # 4. Embedded credentials (@ symbol)
    if "@" in parsed.netloc:
        score += _add_warning(
            warnings, "at_symbol", "Deceptive '@' Authority Trick",
            "Contains '@' in the authority section, which browsers interpret to mask the real destination host.",
            "high", 35,
        )

    # 5. URL shortener
    if host in SHORTENERS or base in SHORTENERS:
        score += _add_warning(
            warnings, "url_shortener", "URL Shortener Detected",
            f"'{host}' hides the true destination website. Never trust shortened links in unsolicited messages.",
            "medium", 22,
        )

    # 6. Punycode / IDN homograph check
    if "xn--" in host:
        score += _add_warning(
            warnings, "punycode", "Punycode / Homograph Domain",
            "Uses internationalized 'xn--' encoding, which attackers use to spoof visually identical letters.",
            "high", 30,
        )

    # 7. Suspicious TLD
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        score += _add_warning(
            warnings, "suspicious_tld", "High-Risk Top-Level Domain",
            f"Domain ends with '.{tld}', a TLD frequently abused for disposable phishing sites.",
            "medium", 16,
        )

    # 8. Excessive subdomains
    subdomain_count = max(0, len(host.split(".")) - len(base.split(".")))
    if subdomain_count >= 3:
        score += _add_warning(
            warnings, "many_subdomains", "Excessive Subdomain Nesting",
            f"Domain has {subdomain_count} subdomain levels, often used to hide the real root domain ('{base}').",
            "medium", 16,
        )

    # 9. Hyphen abuse in domain
    if host.count("-") >= 3:
        score += _add_warning(
            warnings, "hyphen_abuse", "Multiple Hyphens in Domain",
            "Contains 3 or more hyphens in the hostname, typical of lookalike phishing domains.",
            "medium", 12,
        )

    # 10. Non-standard port
    if parsed.port and parsed.port not in (80, 443):
        score += _add_warning(
            warnings, "unusual_port", "Non-Standard Port",
            f"Specifies port {parsed.port} instead of standard web ports 80/443.",
            "medium", 15,
        )

    # 11. Brand impersonation on non-official domain
    is_official = base in LEGIT_DOMAINS or host in LEGIT_DOMAINS
    if not is_official:
        matched_brands = [b for b in IMPERSONATED_BRANDS if b in host.replace("-", "")]
        if matched_brands:
            score += _add_warning(
                warnings, "brand_impersonation", "Possible Brand Impersonation",
                f"Hostname references known brand keyword(s) ({', '.join(matched_brands[:3])}) on unofficial domain '{base}'.",
                "high", 28,
            )

    # 12. Phishing keywords in URL path/host
    matched_kw = [kw for kw in PHISHING_KEYWORDS if kw in full_lower]
    if matched_kw and not is_official:
        pts = min(24, 8 * len(matched_kw))
        score += _add_warning(
            warnings, "phishing_keywords", "Phishing Keywords in URL",
            f"Contains high-risk keywords: {', '.join(matched_kw[:6])}.",
            "medium" if pts < 16 else "high", pts,
        )

    # 13. Dangerous file extension download
    if path.lower().endswith(DANGEROUS_EXTENSIONS):
        ext = "." + path.rsplit(".", 1)[-1].lower()
        score += _add_warning(
            warnings, "direct_download", "Direct Executable / Archive Download",
            f"URL points directly to a '{ext}' file download, which may carry malware.",
            "high", 26,
        )

    # 14. Excessively long URL or heavy encoding
    if len(url) > 120:
        score += _add_warning(
            warnings, "long_url", "Unusually Long URL",
            f"URL length is {len(url)} characters; attackers pad URLs to obscure the real domain on mobile screens.",
            "low", 8,
        )
    if full_lower.count("%") >= 5:
        score += _add_warning(
            warnings, "heavy_encoding", "Heavy URL Encoding",
            "Contains numerous percent-encoded characters that may attempt to evade filters.",
            "low", 10,
        )
    if "//" in path:
        score += _add_warning(
            warnings, "double_slash", "Double Slash in Path",
            "Contains '//' in the URL path, sometimes used in open-redirect obfuscation.",
            "low", 8,
        )
    if len(query) > 100 and re.search(r"(redirect|next|url|target|goto)=", query, re.I):
        score += _add_warning(
            warnings, "open_redirect", "Possible Redirect Parameter",
            "Query string contains a redirect-style parameter with a long payload.",
            "medium", 12,
        )

    # Safe bonus note for known official HTTPS domain
    if is_official and uses_https and not warnings:
        score = 0

    score = max(0, min(100, score))
    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    recommendations: list[str] = []
    if risk_level == "High":
        recommendations.extend([
            "Do NOT open this link or enter any personal, banking, or OTP details.",
            "Save the URL in your Incident Evidence Locker if it was sent as part of a scam attempt.",
            "Report suspected phishing targeting Indian users at https://cybercrime.gov.in/.",
        ])
    elif risk_level == "Medium":
        recommendations.extend([
            "Avoid logging in through this link; navigate manually via an official bookmark or app.",
            "Inspect the root domain ('" + base + "') carefully for subtle misspellings.",
        ])
    else:
        recommendations.extend([
            "Static analysis found few phishing indicators, but HTTPS and low risk do not guarantee safety.",
            "Always confirm the sender and avoid downloading unexpected files.",
        ])

    return {
        "url": url,
        "domain": host,
        "uses_https": uses_https,
        "risk_score": score,
        "risk_level": risk_level,
        "warnings": warnings,
        "recommendations": recommendations,
    }
