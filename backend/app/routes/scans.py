"""Threat scanning routes: scam messages, screenshots (OCR), phishing URLs, APKs, history."""
from __future__ import annotations

import json
import uuid
import zipfile
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import ApkAnalysis, PhishingAnalysis, ScanHistory, ScamMessageAnalysis, User
from ..schemas import (
    ApkScanResponse,
    MessageScanRequest,
    ScamScanResponse,
    ScanHistoryItem,
    UrlScanRequest,
    UrlScanResponse,
)
from ..security import get_current_user
from ..services.apk_analyzer import LIMITATIONS_NOTE, analyze_apk_file
from ..services.ocr_service import extract_text_from_image
from ..services.phishing_analyzer import analyze_url
from ..services.scam_analyzer import analyze_scam_message
from ..services.virustotal_service import lookup_hash_reputation, lookup_url_reputation

router = APIRouter(prefix="/api/scans", tags=["Threat Scans"])

ALLOWED_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}


def _safe_filename(name: str, fallback: str = "file") -> str:
    clean = Path(name or fallback).name.strip()
    return clean[:200] if clean else fallback


def _record_history(
    db: Session,
    user_id: int,
    scan_type: str,
    target_summary: str,
    risk_score: int,
    risk_level: str,
    reference_id: int,
    analysis_source: str,
) -> None:
    db.add(ScanHistory(
        user_id=user_id,
        scan_type=scan_type,
        target_summary=target_summary[:250],
        risk_score=risk_score,
        risk_level=risk_level,
        reference_id=reference_id,
        analysis_source=analysis_source[:40],
    ))
    db.commit()


@router.post("/message", response_model=ScamScanResponse, status_code=status.HTTP_201_CREATED)
def scan_message(
    payload: MessageScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    text = payload.message.strip()
    result = analyze_scam_message(text)

    record = ScamMessageAnalysis(
        user_id=current_user.id,
        input_type="text",
        original_text=text,
        extracted_text=None,
        image_filename=None,
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        indicators_json=json.dumps(result["indicators"]),
        reasons_json=json.dumps(result["reasons"]),
        recommendations_json=json.dumps(result["recommendations"]),
        summary=result["summary"],
        analysis_source=result["analysis_source"],
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    _record_history(
        db,
        current_user.id,
        payload.category,
        text.replace("\n", " ")[:120],
        result["risk_score"],
        result["risk_level"],
        record.id,
        result["analysis_source"],
    )

    return ScamScanResponse(
        id=record.id,
        input_type="text",
        analyzed_text=text,
        ocr_status=None,
        risk_score=record.risk_score,
        risk_level=record.risk_level,
        summary=record.summary,
        indicators=result["indicators"],
        reasons=result["reasons"],
        recommendations=result["recommendations"],
        analysis_source=record.analysis_source,
        created_at=record.created_at,
    )


@router.post("/screenshot", response_model=ScamScanResponse, status_code=status.HTTP_201_CREATED)
async def scan_screenshot(
    file: UploadFile = File(...),
    manual_text: Optional[str] = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    orig_name = _safe_filename(file.filename or "screenshot.png", "screenshot.png")
    ext = Path(orig_name).suffix.lower()
    if ext not in ALLOWED_IMAGE_EXTS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported image format '{ext}'. Allowed: {', '.join(sorted(ALLOWED_IMAGE_EXTS))}.",
        )

    data = await file.read()
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded image file is empty.")
    if len(data) > settings.MAX_IMAGE_SIZE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Image exceeds max size of {settings.MAX_IMAGE_SIZE_BYTES // (1024 * 1024)} MB.",
        )

    stored_name = f"{uuid.uuid4().hex}{ext}"
    saved_path = settings.UPLOAD_DIR / "screenshots" / stored_name
    saved_path.write_bytes(data)

    extracted_text, ocr_status = extract_text_from_image(saved_path)
    text_to_analyze = extracted_text or (manual_text or "").strip()

    if not text_to_analyze:
        # Clean up? Keep file reference or remove to avoid orphan files.
        saved_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Could not extract text from screenshot ({ocr_status}). Please paste the message text alongside the screenshot or install Tesseract OCR.",
        )

    result = analyze_scam_message(text_to_analyze)
    record = ScamMessageAnalysis(
        user_id=current_user.id,
        input_type="screenshot",
        original_text=(manual_text or "").strip() or text_to_analyze,
        extracted_text=extracted_text or None,
        image_filename=orig_name,
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        indicators_json=json.dumps(result["indicators"]),
        reasons_json=json.dumps(result["reasons"]),
        recommendations_json=json.dumps(result["recommendations"]),
        summary=result["summary"],
        analysis_source=result["analysis_source"],
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    _record_history(
        db,
        current_user.id,
        "screenshot",
        f"[{orig_name}] {text_to_analyze.replace(chr(10), ' ')[:95]}",
        result["risk_score"],
        result["risk_level"],
        record.id,
        result["analysis_source"],
    )

    return ScamScanResponse(
        id=record.id,
        input_type="screenshot",
        analyzed_text=text_to_analyze,
        ocr_status=ocr_status,
        risk_score=record.risk_score,
        risk_level=record.risk_level,
        summary=record.summary,
        indicators=result["indicators"],
        reasons=result["reasons"],
        recommendations=result["recommendations"],
        analysis_source=record.analysis_source,
        created_at=record.created_at,
    )


@router.post("/url", response_model=UrlScanResponse, status_code=status.HTTP_201_CREATED)
def scan_url(
    payload: UrlScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    result = analyze_url(payload.url)
    vt_result = lookup_url_reputation(result["url"])

    record = PhishingAnalysis(
        user_id=current_user.id,
        url=result["url"],
        domain=result["domain"],
        uses_https=result["uses_https"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        warnings_json=json.dumps(result["warnings"]),
        recommendations_json=json.dumps(result["recommendations"]),
        virustotal_json=json.dumps(vt_result) if vt_result else None,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    source = "heuristic+virustotal" if vt_result and vt_result.get("status") == "found" else "static-url-analyzer"
    _record_history(
        db,
        current_user.id,
        "phishing",
        result["url"][:140],
        result["risk_score"],
        result["risk_level"],
        record.id,
        source,
    )

    return UrlScanResponse(
        id=record.id,
        url=record.url,
        domain=record.domain,
        uses_https=record.uses_https,
        risk_score=record.risk_score,
        risk_level=record.risk_level,
        warnings=result["warnings"],
        recommendations=result["recommendations"],
        virustotal=vt_result,
        created_at=record.created_at,
    )


@router.post("/apk", response_model=ApkScanResponse, status_code=status.HTTP_201_CREATED)
async def scan_apk(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    orig_name = _safe_filename(file.filename or "app.apk", "app.apk")
    if not orig_name.lower().endswith(".apk"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only Android .apk files are accepted.",
        )

    data = await file.read(settings.MAX_APK_SIZE_BYTES + 1)
    if not data:
        raise HTTPException(status_code=400, detail="Uploaded APK file is empty.")
    if len(data) > settings.MAX_APK_SIZE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"APK exceeds max size limit of {settings.MAX_APK_SIZE_BYTES // (1024 * 1024)} MB.",
        )

    # Validate ZIP magic bytes before processing
    if not data[:4].startswith(b"PK\x03\x04"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid APK file: file header is not a valid ZIP/APK archive.",
        )

    stored_path = settings.UPLOAD_DIR / "apks" / f"{uuid.uuid4().hex}.apk"
    stored_path.write_bytes(data)

    try:
        if not zipfile.is_zipfile(stored_path):
            raise HTTPException(status_code=400, detail="Uploaded file is corrupted or not a valid APK archive.")
        result = analyze_apk_file(stored_path, orig_name, len(data))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        # Remove uploaded APK after static analysis to keep disk safe and clean.
        stored_path.unlink(missing_ok=True)

    vt_result = lookup_hash_reputation(result["sha256_hash"])

    record = ApkAnalysis(
        user_id=current_user.id,
        filename=result["filename"],
        file_size=result["file_size"],
        sha256_hash=result["sha256_hash"],
        md5_hash=result["md5_hash"],
        app_name=result["app_name"],
        package_name=result["package_name"],
        version_name=result["version_name"],
        version_code=result["version_code"],
        min_sdk=result["min_sdk"],
        target_sdk=result["target_sdk"],
        permissions_json=json.dumps(result["permissions"]),
        dangerous_permissions_json=json.dumps(result["dangerous_permissions"]),
        suspicious_combos_json=json.dumps(result["suspicious_combos"]),
        recommendations_json=json.dumps(result["recommendations"]),
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        analyzer_used=result["analyzer_used"],
        virustotal_json=json.dumps(vt_result) if vt_result else None,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    summary = result["package_name"] or result["filename"]
    _record_history(
        db,
        current_user.id,
        "apk",
        summary[:140],
        result["risk_score"],
        result["risk_level"],
        record.id,
        result["analyzer_used"],
    )

    return ApkScanResponse(
        id=record.id,
        filename=record.filename,
        file_size=record.file_size,
        sha256_hash=record.sha256_hash,
        md5_hash=record.md5_hash,
        app_name=record.app_name,
        package_name=record.package_name,
        version_name=record.version_name,
        version_code=record.version_code,
        min_sdk=record.min_sdk,
        target_sdk=record.target_sdk,
        permissions=result["permissions"],
        dangerous_permissions=result["dangerous_permissions"],
        suspicious_combos=result["suspicious_combos"],
        recommendations=result["recommendations"],
        risk_score=record.risk_score,
        risk_level=record.risk_level,
        analyzer_used=record.analyzer_used,
        limitations_note=LIMITATIONS_NOTE,
        virustotal=vt_result,
        created_at=record.created_at,
    )


@router.get("/history", response_model=list[ScanHistoryItem])
def get_scan_history(
    scan_type: Optional[str] = Query(default=None),
    limit: int = Query(default=30, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(ScanHistory).filter(ScanHistory.user_id == current_user.id)
    if scan_type and scan_type != "all":
        q = q.filter(ScanHistory.scan_type == scan_type)
    items = q.order_by(ScanHistory.created_at.desc()).limit(limit).all()
    return [
        ScanHistoryItem(
            id=i.id,
            scan_type=i.scan_type,
            target_summary=i.target_summary,
            risk_score=i.risk_score,
            risk_level=i.risk_level,
            analysis_source=i.analysis_source,
            created_at=i.created_at,
        )
        for i in items
    ]


_DETAIL_MODELS = {
    "message": ScamMessageAnalysis, "screenshot": ScamMessageAnalysis, "digital_arrest": ScamMessageAnalysis,
    "phishing": PhishingAnalysis, "apk": ApkAnalysis,
}


@router.get("/history/{history_id}")
def get_scan_report(history_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    item = db.query(ScanHistory).filter_by(id=history_id, user_id=current_user.id).first()
    if not item:
        raise HTTPException(status_code=404, detail="Report not found.")
    report = {}
    model = _DETAIL_MODELS.get(item.scan_type)
    row = db.query(model).filter_by(id=item.reference_id, user_id=current_user.id).first() if model else None
    if row:
        for col in row.__table__.columns:
            if col.name in ("id", "user_id", "created_at"):
                continue
            value = getattr(row, col.name)
            if col.name.endswith("_json"):
                report[col.name[:-5]] = json.loads(value) if value else None
            else:
                report[col.name] = value
    return {
        "id": item.id, "scan_type": item.scan_type, "target_summary": item.target_summary,
        "risk_score": item.risk_score, "risk_level": item.risk_level,
        "analysis_source": item.analysis_source, "created_at": item.created_at, "report": report,
    }


@router.delete("/history")
def clear_history(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Delete the caller's scan history and reports only. Quiz results and evidence are kept."""
    count = db.query(ScanHistory).filter_by(user_id=current_user.id).delete()
    for model in (ScamMessageAnalysis, PhishingAnalysis, ApkAnalysis):
        db.query(model).filter_by(user_id=current_user.id).delete()
    db.commit()
    return {"deleted": count}
