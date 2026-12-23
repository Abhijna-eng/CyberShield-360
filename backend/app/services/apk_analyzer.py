"""Static Android APK safety inspector using Androguard with safe zipfile fallback."""
from __future__ import annotations

import hashlib
import logging
import re
import zipfile
from pathlib import Path
from typing import Any

logger = logging.getLogger("cybershield360.apk")

LIMITATIONS_NOTE = (
    "Static permission analysis alone cannot prove an APK is malware or completely safe. "
    "Some legitimate apps request sensitive permissions, while malicious apps may also hide behavior "
    "through obfuscation, dynamic code loading, or server-side payloads. Always combine static checks "
    "with trusted app stores, developer verification, and dynamic/reputation scanning."
)

# Permission -> (severity, weight, explanation)
DANGEROUS_PERMISSIONS: dict[str, tuple[str, int, str]] = {
    "android.permission.READ_SMS": ("high", 16, "Can read incoming SMS messages including banking OTPs."),
    "android.permission.RECEIVE_SMS": ("high", 16, "Can intercept incoming SMS messages in real time."),
    "android.permission.SEND_SMS": ("high", 16, "Can send SMS messages silently (premium-rate fraud/worm spread)."),
    "android.permission.READ_CALL_LOG": ("high", 12, "Can access full call history."),
    "android.permission.PROCESS_OUTGOING_CALLS": ("high", 12, "Can monitor or redirect outgoing calls."),
    "android.permission.CALL_PHONE": ("medium", 9, "Can initiate phone calls without user confirmation."),
    "android.permission.RECORD_AUDIO": ("high", 14, "Can record microphone audio."),
    "android.permission.CAMERA": ("medium", 9, "Can capture photos and video."),
    "android.permission.ACCESS_FINE_LOCATION": ("medium", 9, "Can track precise GPS location."),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("high", 14, "Can track location continuously in the background."),
    "android.permission.READ_CONTACTS": ("medium", 8, "Can harvest your entire contact list."),
    "android.permission.WRITE_CONTACTS": ("medium", 8, "Can modify or inject contacts."),
    "android.permission.READ_EXTERNAL_STORAGE": ("medium", 6, "Can read files/media stored on the device."),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("medium", 6, "Can modify or delete shared storage files."),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("high", 14, "Broad access to all files on the device."),
    "android.permission.SYSTEM_ALERT_WINDOW": ("high", 15, "Can draw overlays over banking/other apps (tapjacking/phishing)."),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("high", 22, "Can read screen content and perform taps on the user's behalf (major banking trojan abuse)."),
    "android.permission.BIND_DEVICE_ADMIN": ("high", 18, "Can lock device or resist uninstallation."),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("high", 15, "Can silently prompt or install additional APKs (dropper behavior)."),
    "android.permission.RECEIVE_BOOT_COMPLETED": ("low", 4, "Runs automatically whenever the phone restarts (persistence)."),
    "android.permission.READ_PHONE_STATE": ("medium", 7, "Can read device identifiers and call state."),
    "android.permission.QUERY_ALL_PACKAGES": ("medium", 8, "Can enumerate every installed app on the device."),
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": ("low", 5, "Can stay alive aggressively in the background."),
    "android.permission.INSTALL_PACKAGES": ("high", 18, "System-level silent install permission."),
}

SUSPICIOUS_COMBOS: list[dict[str, Any]] = [
    {
        "title": "OTP Interception & Exfiltration",
        "required_any": [
            {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"},
            {"android.permission.INTERNET"},
        ],
        "severity": "high",
        "points": 16,
        "description": "Can read incoming SMS/OTPs and transmit them to a remote server.",
    },
    {
        "title": "Banking Overlay / Screen Control",
        "required_any": [
            {"android.permission.BIND_ACCESSIBILITY_SERVICE"},
            {"android.permission.SYSTEM_ALERT_WINDOW"},
        ],
        "severity": "high",
        "points": 18,
        "description": "Combines accessibility abuse with screen overlays — frequently seen in Android banking trojans.",
    },
    {
        "title": "Malware Dropper Pattern",
        "required_any": [
            {"android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.INSTALL_PACKAGES"},
            {"android.permission.INTERNET"},
        ],
        "severity": "high",
        "points": 14,
        "description": "Can download and prompt installation of secondary payloads over the internet.",
    },
    {
        "title": "Covert Surveillance Profile",
        "required_any": [
            {"android.permission.RECORD_AUDIO", "android.permission.CAMERA"},
            {"android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION"},
            {"android.permission.INTERNET"},
        ],
        "severity": "high",
        "points": 15,
        "description": "Can capture audio/camera plus GPS location and upload collected data.",
    },
    {
        "title": "Persistent Background Spyware",
        "required_any": [
            {"android.permission.RECEIVE_BOOT_COMPLETED"},
            {"android.permission.READ_SMS", "android.permission.READ_CALL_LOG", "android.permission.READ_CONTACTS"},
            {"android.permission.INTERNET"},
        ],
        "severity": "medium",
        "points": 12,
        "description": "Auto-starts on boot with access to sensitive communications and network connectivity.",
    },
    {
        "title": "Hard-to-Remove Control App",
        "required_any": [
            {"android.permission.BIND_DEVICE_ADMIN"},
            {"android.permission.SYSTEM_ALERT_WINDOW", "android.permission.BIND_ACCESSIBILITY_SERVICE"},
        ],
        "severity": "high",
        "points": 15,
        "description": "Requests device-admin privileges alongside screen/accessibility controls.",
    },
]


def compute_file_hashes(file_path: Path) -> tuple[str, str]:
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), md5.hexdigest()


def _extract_with_androguard(file_path: Path) -> dict[str, Any]:
    from androguard.core.apk import APK  # type: ignore

    apk = APK(str(file_path))
    perms = sorted(set(apk.get_permissions() or []))
    return {
        "app_name": apk.get_app_name() or None,
        "package_name": apk.get_package() or None,
        "version_name": apk.get_androidversion_name() or None,
        "version_code": str(apk.get_androidversion_code()) if apk.get_androidversion_code() is not None else None,
        "min_sdk": str(apk.get_min_sdk_version()) if apk.get_min_sdk_version() is not None else None,
        "target_sdk": str(apk.get_target_sdk_version()) if apk.get_target_sdk_version() is not None else None,
        "permissions": perms,
        "analyzer_used": "androguard",
    }


def _extract_with_zip_fallback(file_path: Path) -> dict[str, Any]:
    """Fallback static inspection of ZIP/APK contents when Androguard fails or is unavailable."""
    perms: set[str] = set()
    package_name = None
    app_name = None

    with zipfile.ZipFile(file_path, "r") as zf:
        if "AndroidManifest.xml" in zf.namelist():
            raw = zf.read("AndroidManifest.xml")
            # Extract ASCII and UTF-16LE permission strings safely
            text_ascii = raw.decode("latin-1", errors="ignore")
            text_utf16 = raw.decode("utf-16le", errors="ignore")
            combined = text_ascii + "\n" + text_utf16
            for m in re.findall(r"android\.permission\.[A-Z0-9_]+", combined):
                perms.add(m)
            pkg_match = re.search(r"package=\"?([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)\"?", combined)
            if pkg_match:
                package_name = pkg_match.group(1)

    return {
        "app_name": app_name,
        "package_name": package_name,
        "version_name": None,
        "version_code": None,
        "min_sdk": None,
        "target_sdk": None,
        "permissions": sorted(perms),
        "analyzer_used": "zip-manifest-fallback",
    }


def analyze_apk_file(file_path: Path, original_filename: str, file_size: int) -> dict[str, Any]:
    with zipfile.ZipFile(file_path) as zf:
        infos = zf.infolist()
        if "AndroidManifest.xml" not in zf.namelist():
            raise ValueError("Not an Android APK: AndroidManifest.xml is missing.")
        if len(infos) > 20000 or sum(i.file_size for i in infos) > 500 * 1024 * 1024:
            raise ValueError("APK rejected: unpacked contents are too large to inspect safely.")
    sha256_hash, md5_hash = compute_file_hashes(file_path)

    metadata: dict[str, Any]
    try:
        metadata = _extract_with_androguard(file_path)
    except Exception as exc:
        logger.warning("Androguard failed on %s (%s); using zip fallback.", original_filename, exc)
        try:
            metadata = _extract_with_zip_fallback(file_path)
        except Exception as zip_exc:
            raise ValueError(f"Invalid or unreadable APK archive: {zip_exc}") from zip_exc

    permissions: list[str] = metadata["permissions"]
    perm_set = set(permissions)

    dangerous_found: list[dict[str, Any]] = []
    score = 0
    for perm in permissions:
        info = DANGEROUS_PERMISSIONS.get(perm)
        if info:
            severity, weight, reason = info
            score += weight
            dangerous_found.append({
                "permission": perm,
                "short_name": perm.split(".")[-1],
                "severity": severity,
                "weight": weight,
                "description": reason,
            })

    combos_found: list[dict[str, Any]] = []
    for combo in SUSPICIOUS_COMBOS:
        if all(bool(perm_set & group) for group in combo["required_any"]):
            score += combo["points"]
            combos_found.append({
                "title": combo["title"],
                "severity": combo["severity"],
                "points": combo["points"],
                "description": combo["description"],
            })

    # Older target SDK note (many sideloaded malware APKs target older APIs)
    target_sdk = metadata.get("target_sdk")
    if target_sdk and target_sdk.isdigit() and int(target_sdk) < 28:
        score += 10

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
            "Avoid installing this APK on your primary device, especially if downloaded from WhatsApp, Telegram, or an SMS link.",
            "Disable 'Install unknown apps' in Android settings and scan your device with Google Play Protect.",
        ])
    elif risk_level == "Medium":
        recommendations.extend([
            "Verify the developer signature and check whether every dangerous permission matches the app's stated purpose.",
            "Deny unnecessary SMS, accessibility, or overlay permissions after installation.",
        ])
    else:
        recommendations.extend([
            "Permission profile appears low risk, but static checks do not guarantee the app is free of hidden threats.",
            "Prefer official app stores (Google Play) and review user feedback and developer identity.",
        ])
    if any(d["short_name"] in ("BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW") for d in dangerous_found):
        recommendations.append("Be extremely cautious granting Accessibility Service or Display-over-other-apps permissions to sideloaded apps.")

    return {
        "filename": original_filename,
        "file_size": file_size,
        "sha256_hash": sha256_hash,
        "md5_hash": md5_hash,
        "app_name": metadata.get("app_name"),
        "package_name": metadata.get("package_name"),
        "version_name": metadata.get("version_name"),
        "version_code": metadata.get("version_code"),
        "min_sdk": metadata.get("min_sdk"),
        "target_sdk": target_sdk,
        "permissions": permissions,
        "dangerous_permissions": dangerous_found,
        "suspicious_combos": combos_found,
        "recommendations": recommendations,
        "risk_score": score,
        "risk_level": risk_level,
        "analyzer_used": metadata["analyzer_used"],
        "limitations_note": LIMITATIONS_NOTE,
    }
