"""SQLAlchemy ORM models for CyberShield 360."""
from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(191), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    scan_history = relationship("ScanHistory", back_populates="user", cascade="all, delete-orphan")
    scam_analyses = relationship("ScamMessageAnalysis", back_populates="user", cascade="all, delete-orphan")
    phishing_analyses = relationship("PhishingAnalysis", back_populates="user", cascade="all, delete-orphan")
    apk_analyses = relationship("ApkAnalysis", back_populates="user", cascade="all, delete-orphan")
    quiz_results = relationship("QuizResult", back_populates="user", cascade="all, delete-orphan")
    incidents = relationship("IncidentReport", back_populates="user", cascade="all, delete-orphan")


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_type = Column(String(32), nullable=False, index=True)  # message | screenshot | phishing | apk
    target_summary = Column(String(255), nullable=False)
    risk_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(String(16), nullable=False, index=True)  # Low | Medium | High
    reference_id = Column(Integer, nullable=True)
    analysis_source = Column(String(40), nullable=False, default="heuristic")
    created_at = Column(DateTime, default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="scan_history")


class ScamMessageAnalysis(Base):
    __tablename__ = "scam_message_analysis"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    input_type = Column(String(24), nullable=False, default="text")  # text | screenshot
    original_text = Column(Text, nullable=False)
    extracted_text = Column(Text, nullable=True)
    image_filename = Column(String(255), nullable=True)
    risk_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(String(16), nullable=False)
    indicators_json = Column(Text, nullable=False, default="[]")
    reasons_json = Column(Text, nullable=False, default="[]")
    recommendations_json = Column(Text, nullable=False, default="[]")
    summary = Column(Text, nullable=False, default="")
    analysis_source = Column(String(40), nullable=False, default="fallback")
    created_at = Column(DateTime, default=utcnow, nullable=False)

    user = relationship("User", back_populates="scam_analyses")


class PhishingAnalysis(Base):
    __tablename__ = "phishing_analysis"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    url = Column(Text, nullable=False)
    domain = Column(String(255), nullable=True)
    uses_https = Column(Boolean, default=False, nullable=False)
    risk_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(String(16), nullable=False)
    warnings_json = Column(Text, nullable=False, default="[]")
    recommendations_json = Column(Text, nullable=False, default="[]")
    virustotal_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    user = relationship("User", back_populates="phishing_analyses")


class ApkAnalysis(Base):
    __tablename__ = "apk_analysis"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    file_size = Column(Integer, nullable=False, default=0)
    sha256_hash = Column(String(64), nullable=False, index=True)
    md5_hash = Column(String(32), nullable=False)
    app_name = Column(String(255), nullable=True)
    package_name = Column(String(255), nullable=True)
    version_name = Column(String(64), nullable=True)
    version_code = Column(String(64), nullable=True)
    min_sdk = Column(String(32), nullable=True)
    target_sdk = Column(String(32), nullable=True)
    permissions_json = Column(Text, nullable=False, default="[]")
    dangerous_permissions_json = Column(Text, nullable=False, default="[]")
    suspicious_combos_json = Column(Text, nullable=False, default="[]")
    recommendations_json = Column(Text, nullable=False, default="[]")
    risk_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(String(16), nullable=False)
    analyzer_used = Column(String(40), nullable=False, default="androguard")
    virustotal_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    user = relationship("User", back_populates="apk_analyses")


class QuizResult(Base):
    __tablename__ = "quiz_results"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    category = Column(String(64), nullable=False, default="general")
    score = Column(Integer, nullable=False)
    total_questions = Column(Integer, nullable=False)
    percentage = Column(Integer, nullable=False)
    answers_json = Column(Text, nullable=False, default="[]")
    created_at = Column(DateTime, default=utcnow, nullable=False)

    user = relationship("User", back_populates="quiz_results")


class IncidentReport(Base):
    __tablename__ = "incident_reports"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    incident_type = Column(String(64), nullable=False, default="other")
    severity = Column(String(16), nullable=False, default="Medium")
    description = Column(Text, nullable=False)
    suspicious_url = Column(Text, nullable=True)
    suspicious_message = Column(Text, nullable=True)
    evidence_original_name = Column(String(255), nullable=True)
    evidence_stored_name = Column(String(255), nullable=True)
    evidence_sha256 = Column(String(64), nullable=True)
    evidence_mime = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    user = relationship("User", back_populates="incidents")
