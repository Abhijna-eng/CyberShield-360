"""Scam message analyzer (Gemini primary with deterministic Python fallback)."""
from __future__ import annotations

import re
from typing import Any

from .gemini_service import analyze_scam_with_gemini

SCAM_RULES: list[dict[str, Any]] = [
    {
        "category": "digital_arrest",
        "label": "Digital Arrest / Authority Threat",
        "severity": "high",
        "weight": 35,
        "patterns": [
            r"\bdigital\s+arrest\b",
            r"\bcbi\b",
            r"\benforcement\s+directorate\b|\bed\s+officer\b",
            r"\bnarcotics\b|\bncb\b",
            r"\barrest\s+warrant\b",
            r"\bsupreme\s+court\b.*\b(order|summon|warrant)\b",
            r"\bmoney\s+laundering\b",
            r"\bcustoms\s+(seized|parcel|held|clearance)\b",
            r"\bfedex\b.*\b(parcel|drugs|passport|customs)\b",
            r"\bstay\s+on\s+(video\s+call|skype|whatsapp\s+call)\b",
        ],
        "reason": "Impersonates law enforcement, courts, or customs to intimidate victims into compliance ('digital arrest' tactic).",
    },
    {
        "category": "credential_theft",
        "label": "OTP / Credential Request",
        "severity": "high",
        "weight": 30,
        "patterns": [
            r"\b(share|send|tell|give|provide|enter|confirm)\b[^.!?\n]{0,40}\b(otp|pin|cvv|password|card\s+number|aadhaar\s+number|bank\s+details)\b",
            r"\bshare\s+(your\s+)?otp\b|\bsend\s+otp\b|\benter\s+otp\b",
            r"\bverify\s+(your\s+)?(pin|cvv|password|mpin|upi\s+pin)\b",
            r"\bkyc\s+(update|expired|suspend|block|verify|pending)\b",
            r"\bpan\s+(card\s+)?(link|update|expire|suspend)\b",
            r"\baadhaar\s+(link|update|verify|suspend)\b",
            r"\bbank\s+account\s+(will\s+be\s+)?(blocked|suspended|frozen|closed)\b",
        ],
        "reason": "Requests OTPs, PINs, passwords, or urgent KYC verification — a common credential/account-takeover indicator.",
    },
    {
        "category": "payment_request",
        "label": "Urgent Payment / Transfer Demand",
        "severity": "high",
        "weight": 28,
        "patterns": [
            r"\btransfer\s+(rs\.?|inr|₹|\d+|money|amount|funds)\b",
            r"\bupi\b|\bgoogle\s+pay\b|\bphonepe\b|\bpaytm\b",
            r"\brefund\s+(failed|pending|claim)\b.*\b(click|link|upi|scan)\b",
            r"\bscan\s+(this\s+)?qr\b",
            r"\bpay\s+(immediately|now|fine|penalty|fee|tax|charges)\b",
            r"\bgift\s+card\b|\bcrypto\b|\bbitcoin\b|\busdt\b",
            r"\bsecurity\s+deposit\b|\bregistration\s+fee\b|\bclearance\s+fee\b",
        ],
        "reason": "Requests money transfer, QR scan, UPI action, gift cards, or upfront fees.",
    },
    {
        "category": "urgency",
        "label": "Urgency & Time Pressure",
        "severity": "medium",
        "weight": 18,
        "patterns": [
            r"\b(urgent|immediately|right\s+now|act\s+now|asap)\b",
            r"\bwithin\s+\d+\s*(min|minute|minutes|hour|hours|hr|hrs)\b",
            r"\b(last\s+warning|final\s+notice|expire[sd]?\s+today|account\s+deactivat)\b",
            r"\bdo\s+not\s+(tell|inform|disconnect|share\s+with\s+anyone)\b",
            r"\belectricity\s+(bill|will\s+be\s+cut|disconnected)\b",
        ],
        "reason": "Uses artificial deadlines, threats of disconnection, or secrecy instructions to rush decisions.",
    },
    {
        "category": "impersonation",
        "label": "Brand / Official Impersonation",
        "severity": "medium",
        "weight": 16,
        "patterns": [
            r"\b(sbi|hdfc|icici|axis\s+bank|pnb|rbi|reserve\s+bank|income\s+tax|trai|telecom)\b",
            r"\b(sim\s+card|mobile\s+number)\s+(will\s+be\s+)?(blocked|deactivated|suspended)\b",
            r"\bcustomer\s+(care|support)\s+(executive|officer)\b",
            r"\bdear\s+(customer|user|valued\s+member)\b",
        ],
        "reason": "Uses generic greetings or invokes trusted banks, telecom regulators, or government bodies.",
    },
    {
        "category": "too_good_to_be_true",
        "label": "Prize / Job / Lottery Lure",
        "severity": "medium",
        "weight": 20,
        "patterns": [
            r"\b(won|winner|lottery|lucky\s+draw|jackpot|cashback|reward\s+points)\b",
            r"\bpart[\s-]?time\s+job\b|\bearn\s+(rs\.?|₹|inr)?\s*\d{3,}.*\bdaily\b",
            r"\blike\s+(youtube|videos|tasks)\s+(and\s+)?earn\b",
            r"\bguaranteed\s+(return|profit|income)\b|\bdouble\s+your\s+money\b",
            r"\binstant\s+loan\b|\bpre[\s-]?approved\s+loan\b",
        ],
        "reason": "Promises unrealistic prizes, effortless daily job income, or guaranteed financial returns.",
    },
    {
        "category": "suspicious_link",
        "label": "Embedded Link / Unofficial Download",
        "severity": "medium",
        "weight": 18,
        "patterns": [
            r"https?://\S+",
            r"\b(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|goo\.gl|shorturl\.at)/\S+",
            r"\.apk\b",
            r"\bdownload\s+(this|the)?\s*(app|file|anydesk|teamviewer|quicksupport)\b",
        ],
        "reason": "Contains links, URL shorteners, APK download references, or remote-access app requests.",
    },
]

SAFETY_ADVICE_RE = re.compile(r"\b(?:never|do\s+not|don't)\s+(?:share|send|enter|disclose|give)\b[^.!?\n,;]*\b(?:otp|pin|cvv|password)\b(?:\s+with\s+anyone)?")

SHORTENER_RE = re.compile(r"\b(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|shorturl\.at)/", re.I)
URL_RE = re.compile(r"https?://[^\s<>'\"]+", re.I)
IP_URL_RE = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}\b")
SUSPICIOUS_TLD_RE = re.compile(r"https?://[^/\s]+\.(?:xyz|top|click|loan|buzz|tk|ml|ga|cf|gq|zip|info|work|icu)(?:[/?#]|$)", re.I)
PHONE_RE = re.compile(r"(?:\+91[\s-]?)?[6-9]\d{9}\b")


def _build_recommendations(risk_level: str, categories: set[str]) -> list[str]:
    recs: list[str] = []
    if "digital_arrest" in categories:
        recs.extend([
            "No Indian police, CBI, ED, or court ever conducts a 'digital arrest' over phone or video call — disconnect immediately.",
            "Do not transfer money to any 'verification' or 'safe' account. Call cybercrime helpline 1930 or report at https://cybercrime.gov.in/.",
        ])
    if "credential_theft" in categories:
        recs.append("Never share OTPs, UPI PINs, CVV, passwords, or Aadhaar/PAN images over SMS, WhatsApp, or email.")
    if "payment_request" in categories:
        recs.append("Remember: you never need to enter a UPI PIN or scan a QR code to RECEIVE money or a refund.")
    if "suspicious_link" in categories:
        recs.append("Do not click embedded links, install APKs from chats, or install remote-access apps like AnyDesk/TeamViewer on a stranger's request.")
    if risk_level == "High":
        recs.extend([
            "Block and report the sender immediately inside WhatsApp/SMS/email.",
            "Preserve screenshots, sender numbers, transaction IDs, and URLs in your Incident Evidence Locker.",
            "If you shared money or credentials, contact your bank immediately and call 1930 within the golden hour.",
        ])
    elif risk_level == "Medium":
        recs.extend([
            "Verify independently by calling the organization's official helpline or visiting its official website/app directly.",
            "Scan any embedded URL in the Phishing URL Scanner before opening it.",
        ])
    else:
        recs.extend([
            "No major scam indicators were triggered, but always verify unexpected requests for money or personal info.",
            "Enable two-factor authentication (2FA) on your banking, email, and messaging accounts.",
        ])
    return list(dict.fromkeys(recs))


def analyze_message_fallback(message: str) -> dict[str, Any]:
    text = message.strip()
    # Safety advice such as "never share your OTP" must not count as a request for it.
    lower = SAFETY_ADVICE_RE.sub(lambda m: " " * len(m.group(0)), text.lower())
    score = 0
    indicators: list[dict[str, Any]] = []
    reasons: list[str] = []
    categories: set[str] = set()

    for rule in SCAM_RULES:
        matched_phrases: list[str] = []
        for pattern in rule["patterns"]:
            for m in re.finditer(pattern, lower, re.IGNORECASE):
                phrase = text[m.start():m.end()].strip()
                if phrase and phrase.lower() not in [p.lower() for p in matched_phrases]:
                    matched_phrases.append(phrase[:80])
                if len(matched_phrases) >= 3:
                    break
        if matched_phrases:
            categories.add(rule["category"])
            score += rule["weight"]
            if len(matched_phrases) > 1:
                score += min(8, (len(matched_phrases) - 1) * 4)
            indicators.append({
                "category": rule["category"],
                "label": rule["label"],
                "evidence": ", ".join(matched_phrases),
                "severity": rule["severity"],
            })
            reasons.append(rule["reason"])

    # Bonus structural signals
    if IP_URL_RE.search(text):
        score += 20
        indicators.append({
            "category": "suspicious_link",
            "label": "Raw IP Address Link",
            "evidence": IP_URL_RE.search(text).group(0),
            "severity": "high",
        })
        reasons.append("Contains a link pointing directly to a numeric IP address instead of a verified domain.")

    if SHORTENER_RE.search(text):
        score += 12
        indicators.append({
            "category": "suspicious_link",
            "label": "Shortened URL",
            "evidence": SHORTENER_RE.search(text).group(0),
            "severity": "medium",
        })
        reasons.append("Uses a URL shortener that hides the true destination website.")

    if SUSPICIOUS_TLD_RE.search(text):
        score += 14
        indicators.append({
            "category": "suspicious_link",
            "label": "High-Risk Domain TLD",
            "evidence": SUSPICIOUS_TLD_RE.search(text).group(0)[:80],
            "severity": "medium",
        })
        reasons.append("Contains a domain using a top-level extension commonly abused in phishing campaigns.")

    # Multi-category combination bonus (e.g. urgency + payment/credential)
    if ("urgency" in categories or "impersonation" in categories) and (
        "credential_theft" in categories or "payment_request" in categories
    ):
        score += 12
        reasons.append("Combines pressure/impersonation with a request for credentials or payment — a classic social engineering pattern.")

    # Shouting / excessive punctuation
    if len(re.findall(r"!{2,}", text)) >= 1 or (len(text) > 25 and sum(1 for c in text if c.isupper()) / max(1, sum(1 for c in text if c.isalpha())) > 0.65):
        score += 6
        indicators.append({
            "category": "urgency",
            "label": "Aggressive Formatting",
            "evidence": "Excessive uppercase text or exclamation marks",
            "severity": "low",
        })

    if URL_RE.search(text) and PHONE_RE.search(text) and score >= 18:
        score += 5

    score = max(0, min(100, score))
    if score >= 60:
        risk_level = "High"
        summary = "High-risk scam patterns detected. Do not respond, click links, share OTPs, or send money."
    elif score >= 30:
        risk_level = "Medium"
        summary = "Suspicious indicators found. Independently verify the sender before taking any action."
    else:
        risk_level = "Low"
        summary = "No strong scam patterns detected by heuristic rules. Remain cautious with unexpected messages."

    if not reasons:
        reasons.append("Message did not match known urgency, impersonation, OTP-theft, or payment-coercion patterns.")

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "summary": summary,
        "indicators": indicators,
        "reasons": reasons,
        "recommendations": _build_recommendations(risk_level, categories),
        "analysis_source": "deterministic-fallback",
    }


def analyze_scam_message(message: str) -> dict[str, Any]:
    """Use Gemini when configured, falling back deterministically otherwise."""
    gemini_result = analyze_scam_with_gemini(message)
    if gemini_result:
        return gemini_result
    return analyze_message_fallback(message)
