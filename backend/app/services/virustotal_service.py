"""Optional VirusTotal API v3 reputation lookup (safe no-op when key is unset)."""
from __future__ import annotations

import base64
import logging
from typing import Any, Optional

import requests

from ..config import settings

logger = logging.getLogger("cybershield360.vt")
VT_BASE = "https://www.virustotal.com/api/v3"


def lookup_url_reputation(url: str) -> Optional[dict[str, Any]]:
    if not settings.VIRUSTOTAL_API_KEY:
        return None
    try:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        resp = requests.get(
            f"{VT_BASE}/urls/{url_id}",
            headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
            timeout=6,
        )
        if resp.status_code == 200:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {"status": "found", "stats": stats}
        return {"status": "not_found", "http_status": resp.status_code}
    except Exception as exc:
        logger.warning("VirusTotal URL lookup failed: %s", exc)
        return {"status": "error", "message": "VirusTotal lookup unavailable."}


def lookup_hash_reputation(sha256_hash: str) -> Optional[dict[str, Any]]:
    if not settings.VIRUSTOTAL_API_KEY:
        return None
    try:
        resp = requests.get(
            f"{VT_BASE}/files/{sha256_hash}",
            headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
            timeout=6,
        )
        if resp.status_code == 200:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return {"status": "found", "stats": stats}
        return {"status": "not_found", "http_status": resp.status_code}
    except Exception as exc:
        logger.warning("VirusTotal hash lookup failed: %s", exc)
        return {"status": "error", "message": "VirusTotal lookup unavailable."}
