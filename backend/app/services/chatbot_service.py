"""Cybersecurity AI Assistant service (Gemini primary, structured rule-based fallback)."""
from __future__ import annotations

from typing import Any

from .gemini_service import chat_with_gemini

SUGGESTED_TOPICS = [
    "How do I spot a Digital Arrest scam?",
    "I clicked a phishing link — what should I do now?",
    "How do I check if an Android APK is safe?",
    "How do I report cybercrime in India (1930)?",
    "Tips for UPI and OTP fraud prevention",
    "How to create strong passwords and enable 2FA",
]

KNOWLEDGE_BASE: list[tuple[list[str], str]] = [
    (
        ["digital arrest", "cbi", "police", "ed ", "enforcement directorate", "narcotics", "customs", "parcel", "video call", "warrant"],
        "**Digital Arrest Scams — Immediate Safety Guidance**\n\n"
        "No Indian police department, CBI, ED, RBI, or court **ever** conducts a 'digital arrest' over phone, WhatsApp, or Skype.\n\n"
        "1. **Disconnect immediately** — do not stay on the video call under pressure.\n"
        "2. **Never transfer money** to any 'verification', 'RBI safe', or 'bail' account.\n"
        "3. **Do not share** Aadhaar, PAN, OTPs, or bank credentials.\n"
        "4. **Preserve evidence** (screenshots, caller numbers, call logs, bank UTR numbers).\n"
        "5. **Report officially**: Call **1930** (National Cybercrime Helpline) immediately or file a complaint at **https://cybercrime.gov.in/**.\n\n"
        "You can also open the **Digital Arrest Emergency Mode** page in the sidebar for a full checklist.",
    ),
    (
        ["phish", "link", "url", "fake website", "clicked"],
        "**Phishing Attack Defense & Recovery**\n\n"
        "- **Warning signs**: Urgent threats, IP-address URLs, URL shorteners (`bit.ly`), misspelled brand domains (`sbi-kyc-update.xyz`), and missing HTTPS.\n"
        "- **If you clicked a link** (without entering data): close the tab, clear cache, and run a device security scan.\n"
        "- **If you entered credentials**: immediately change your password from a clean device, enable 2FA, log out other active sessions, and notify your bank.\n"
        "- **Check before clicking**: paste suspicious links into the **Phishing URL Scanner** (static check — never visits the site).",
    ),
    (
        ["apk", "android", "sideload", "malicious app", "malware", "permission", "play protect", "anydesk", "teamviewer"],
        "**Malicious Android APK Prevention**\n\n"
        "- Never install `.apk` files received via WhatsApp, Telegram, SMS, or unknown ads (common fake KYC, challan, or wedding-invite traps).\n"
        "- **High-risk permissions to scrutinize**: `BIND_ACCESSIBILITY_SERVICE`, `SYSTEM_ALERT_WINDOW`, `READ_SMS`/`RECEIVE_SMS`, `REQUEST_INSTALL_PACKAGES`, and `BIND_DEVICE_ADMIN`.\n"
        "- **Important**: static permission analysis highlights risk indicators, but cannot prove an APK is malware or safe on its own.\n"
        "- **If installed accidentally**: enable Airplane Mode, uninstall the app (revoke Device Admin first if needed), scan with Google Play Protect, change banking passwords from another device, and check SMS/call forwarding settings.",
    ),
    (
        ["1930", "report", "cybercrime", "complaint", "india", "portal", "golden hour"],
        "**How to Report Cybercrime in India**\n\n"
        "1. **Financial fraud (urgent)**: Dial **1930** immediately — early reporting inside the 'golden hour' helps freeze stolen funds before withdrawal.\n"
        "2. **Online portal**: Submit your complaint with evidence at **https://cybercrime.gov.in/**.\n"
        "3. **Inform your bank**: Freeze cards/UPI/net banking and request a dispute ticket.\n"
        "4. **Keep evidence ready**: Transaction UTR/reference numbers, screenshots, suspicious URLs, SMS headers, phone numbers, and chat exports.\n"
        "5. Use the **Incident Evidence Locker** to store everything securely with SHA-256 integrity hashes.",
    ),
    (
        ["upi", "otp", "qr", "fraud", "refund", "kyc", "scam", "bank"],
        "**UPI, OTP & Online Fraud Prevention**\n\n"
        "- **Golden rule**: You **never** need to enter your UPI PIN or scan a QR code to *receive* money or a refund.\n"
        "- Never share OTPs, CVVs, net banking passwords, or screen-sharing codes (AnyDesk/TeamViewer/RustDesk).\n"
        "- KYC updates should only be done inside your bank's official app or in person at a branch — never via SMS links.\n"
        "- Enable SMS/email transaction alerts and set conservative daily UPI limits.",
    ),
    (
        ["password", "2fa", "mfa", "authentication", "account", "hacked", "breach", "passkey"],
        "**Password & Account Security Best Practices**\n\n"
        "- Use unique, **12+ character passphrases** for every account (a password manager makes this easy).\n"
        "- Enable **Two-Factor Authentication (2FA)** — prefer authenticator apps (TOTP) or passkeys over SMS where possible.\n"
        "- Never reuse your email or banking password on other websites.\n"
        "- Review active login sessions regularly and remove unrecognized devices.\n"
        "- Keep your phone OS, browser, and antivirus/Play Protect updated.",
    ),
]


def get_assistant_reply(message: str, history: list[dict[str, str]]) -> dict[str, Any]:
    gemini_reply = chat_with_gemini(message, history)
    if gemini_reply:
        return {
            "reply": gemini_reply,
            "source": "gemini",
            "suggested_topics": SUGGESTED_TOPICS[:4],
        }

    lower = message.lower()
    matched_sections: list[str] = []
    for keywords, response in KNOWLEDGE_BASE:
        if any(kw in lower for kw in keywords):
            matched_sections.append(response)

    if matched_sections:
        reply = "\n\n---\n\n".join(matched_sections[:2])
    else:
        reply = (
            "I am running in **offline rule-based fallback mode** (no `GEMINI_API_KEY` configured yet). "
            "I can give detailed guidance on:\n\n"
            "- **Digital Arrest scams** & fake police/CBI/customs threats\n"
            "- **Phishing links** & what to do if you clicked one\n"
            "- **Malicious Android APKs** & dangerous permissions\n"
            "- **UPI, OTP, and KYC fraud prevention**\n"
            "- **Password safety & 2FA/account recovery**\n"
            "- **Reporting cybercrime in India** (**1930** / **https://cybercrime.gov.in/**)\n\n"
            "Try asking about one of these topics, or use **Scam Detective**, **Phishing URL Scanner**, or **APK Safety Inspector** for live analysis."
        )

    return {
        "reply": reply,
        "source": "rule-based-fallback",
        "suggested_topics": SUGGESTED_TOPICS[:4],
    }
