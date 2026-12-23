"""OCR text extraction service for suspicious message screenshots."""
from __future__ import annotations

import logging
import shutil
from pathlib import Path

from ..config import settings

logger = logging.getLogger("cybershield360.ocr")


def extract_text_from_image(image_path: Path) -> tuple[str, str]:
    """Return (extracted_text, status_message)."""
    try:
        from PIL import Image
    except ImportError:
        return "", "unavailable: Pillow is not installed."

    try:
        import pytesseract
    except ImportError:
        return "", "unavailable: pytesseract is not installed."

    tesseract_bin = settings.TESSERACT_CMD or shutil.which("tesseract")
    if not tesseract_bin:
        return (
            "",
            "ocr-binary-missing: Tesseract OCR engine is not installed on this server. "
            "Install Tesseract OCR (or paste the message text manually) for automatic screenshot extraction.",
        )

    pytesseract.pytesseract.tesseract_cmd = tesseract_bin
    try:
        with Image.open(image_path) as img:
            gray = img.convert("L")
            text = pytesseract.image_to_string(gray)
            cleaned = (text or "").strip()
            if not cleaned:
                return "", "no-text-found: Image was processed, but no readable text was detected."
            return cleaned, "ok"
    except Exception as exc:
        logger.warning("OCR extraction failed: %s", exc)
        return "", f"error: {exc}"
