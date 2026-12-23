"""Pydantic v2 request/response schemas."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional
from pydantic import BaseModel, EmailStr, Field, field_validator


# --- Auth ---
class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class UserResponse(BaseModel):
    id: int
    full_name: str
    email: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


# --- Scam Detective ---
class MessageScanRequest(BaseModel):
    message: str = Field(..., min_length=3, max_length=15000)
    category: Literal["message", "digital_arrest"] = "message"


class ScamScanResponse(BaseModel):
    id: int
    input_type: str
    analyzed_text: str
    ocr_status: Optional[str] = None
    risk_score: int
    risk_level: str
    summary: str
    indicators: list[dict[str, Any]]
    reasons: list[str]
    recommendations: list[str]
    analysis_source: str
    created_at: datetime


# --- Phishing URL Scanner ---
class UrlScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)

    @field_validator("url")
    @classmethod
    def looks_like_url(cls, v: str) -> str:
        v = v.strip()
        if any(c.isspace() for c in v) or not ("." in v or "://" in v):
            raise ValueError("Enter a single link, such as example.com/page. For messages, use the text box.")
        return v


class UrlScanResponse(BaseModel):
    id: int
    url: str
    domain: Optional[str]
    uses_https: bool
    risk_score: int
    risk_level: str
    warnings: list[dict[str, Any]]
    recommendations: list[str]
    virustotal: Optional[dict[str, Any]] = None
    created_at: datetime


# --- APK Inspector ---
class ApkScanResponse(BaseModel):
    id: int
    filename: str
    file_size: int
    sha256_hash: str
    md5_hash: str
    app_name: Optional[str]
    package_name: Optional[str]
    version_name: Optional[str]
    version_code: Optional[str]
    min_sdk: Optional[str]
    target_sdk: Optional[str]
    permissions: list[str]
    dangerous_permissions: list[dict[str, Any]]
    suspicious_combos: list[dict[str, Any]]
    recommendations: list[str]
    risk_score: int
    risk_level: str
    analyzer_used: str
    limitations_note: str
    virustotal: Optional[dict[str, Any]] = None
    created_at: datetime


# --- Chatbot ---
class ChatMessage(BaseModel):
    role: str = Field(..., pattern="^(user|assistant)$")
    content: str = Field(..., min_length=1, max_length=4000)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    history: list[ChatMessage] = Field(default_factory=list)


class ChatResponse(BaseModel):
    reply: str
    source: str
    suggested_topics: list[str] = Field(default_factory=list)


# --- Incidents ---
class IncidentResponse(BaseModel):
    id: int
    title: str
    incident_type: str
    severity: str
    description: str
    suspicious_url: Optional[str] = None
    suspicious_message: Optional[str] = None
    evidence_original_name: Optional[str] = None
    evidence_sha256: Optional[str] = None
    evidence_mime: Optional[str] = None
    has_attachment: bool
    created_at: datetime


# --- Quiz ---
class QuizSubmitRequest(BaseModel):
    category: str = Field(default="all", max_length=64)
    answers: dict[str, int]  # question_id -> chosen option index


class QuizResultResponse(BaseModel):
    id: int
    category: str
    score: int
    total_questions: int
    percentage: int
    review: list[dict[str, Any]]
    created_at: datetime


# --- Dashboard ---
class ScanHistoryItem(BaseModel):
    id: int
    scan_type: str
    target_summary: str
    risk_score: int
    risk_level: str
    analysis_source: str
    created_at: datetime


class DashboardStatsResponse(BaseModel):
    total_scans: int
    phishing_scans: int
    suspicious_messages_detected: int
    message_scans: int
    apk_scans: int
    high_risk_findings: int
    medium_risk_findings: int
    low_risk_findings: int
    incidents_saved: int
    quizzes_completed: int
    best_quiz_score: int
    safety_score: int
    recent_scans: list[ScanHistoryItem]
    scan_breakdown: dict[str, int]
    risk_breakdown: dict[str, int]
    threat_categories: dict[str, int] = Field(default_factory=dict)
