"""Personal Cyber Risk Dashboard statistics route (100% DB-backed)."""
from __future__ import annotations

import json
from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import IncidentReport, QuizResult, ScamMessageAnalysis, ScanHistory, User
from ..schemas import DashboardStatsResponse, ScanHistoryItem
from ..security import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scans = (
        db.query(ScanHistory)
        .filter(ScanHistory.user_id == current_user.id)
        .order_by(ScanHistory.created_at.desc())
        .all()
    )

    total_scans = len(scans)
    phishing_scans = sum(1 for s in scans if s.scan_type == "phishing")
    message_scans = sum(1 for s in scans if s.scan_type in ("message", "screenshot", "digital_arrest"))
    suspicious_messages_detected = sum(
        1 for s in scans if s.scan_type in ("message", "screenshot", "digital_arrest") and s.risk_level in ("Medium", "High")
    )
    apk_scans = sum(1 for s in scans if s.scan_type == "apk")

    high_risk = sum(1 for s in scans if s.risk_level == "High")
    medium_risk = sum(1 for s in scans if s.risk_level == "Medium")
    low_risk = sum(1 for s in scans if s.risk_level == "Low")

    threats: Counter[str] = Counter()
    for (raw,) in db.query(ScamMessageAnalysis.indicators_json).filter_by(user_id=current_user.id):
        threats.update({str(i.get("category", "other")) for i in json.loads(raw or "[]") if isinstance(i, dict)})

    incidents_saved = (
        db.query(IncidentReport)
        .filter(IncidentReport.user_id == current_user.id)
        .count()
    )
    quizzes = (
        db.query(QuizResult)
        .filter(QuizResult.user_id == current_user.id)
        .all()
    )
    quizzes_completed = len(quizzes)
    best_quiz_score = max((q.percentage for q in quizzes), default=0)

    # Transparent personal cyber safety score (0-100):
    # Base 70; rewards awareness quiz mastery and active scanning hygiene,
    # mildly adjusts downward for unmitigated high-risk exposure ratio.
    score = 70
    if total_scans > 0:
        score += min(15, total_scans * 2)
        risk_penalty = int((high_risk * 10 + medium_risk * 4) / max(1, total_scans))
        score -= min(30, risk_penalty)
    if quizzes_completed > 0:
        score += int(best_quiz_score * 0.15)
    safety_score = max(10, min(100, score))

    recent = [
        ScanHistoryItem(
            id=s.id,
            scan_type=s.scan_type,
            target_summary=s.target_summary,
            risk_score=s.risk_score,
            risk_level=s.risk_level,
            analysis_source=s.analysis_source,
            created_at=s.created_at,
        )
        for s in scans[:10]
    ]

    return DashboardStatsResponse(
        total_scans=total_scans,
        phishing_scans=phishing_scans,
        suspicious_messages_detected=suspicious_messages_detected,
        message_scans=message_scans,
        apk_scans=apk_scans,
        high_risk_findings=high_risk,
        medium_risk_findings=medium_risk,
        low_risk_findings=low_risk,
        incidents_saved=incidents_saved,
        quizzes_completed=quizzes_completed,
        best_quiz_score=best_quiz_score,
        safety_score=safety_score,
        recent_scans=recent,
        scan_breakdown={
            "Phishing URL": phishing_scans,
            "Scam Message": message_scans,
            "APK Inspector": apk_scans,
        },
        threat_categories=dict(threats.most_common()),
        risk_breakdown={
            "High": high_risk,
            "Medium": medium_risk,
            "Low": low_risk,
        },
    )
