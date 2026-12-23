"""Cybersecurity Awareness quiz questions, grading, and saved result routes."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import QuizResult, User
from ..schemas import QuizResultResponse, QuizSubmitRequest
from ..security import get_current_user

router = APIRouter(prefix="/api/awareness", tags=["Cybersecurity Awareness"])

QUIZ_QUESTIONS: list[dict[str, Any]] = [
    {
        "id": "q1",
        "category": "digital_arrest",
        "question": "A caller on Skype wearing a police uniform claims your Aadhaar was used in money laundering and orders you to stay on video call ('digital arrest'). What should you do?",
        "options": [
            "Stay on the call and transfer the security deposit for verification",
            "Disconnect immediately — Indian law enforcement never conducts digital arrests over video calls",
            "Share your Aadhaar and bank balance so they can clear your name",
            "Install AnyDesk so the officer can inspect your phone",
        ],
        "correct_index": 1,
        "explanation": "There is no legal provision for 'digital arrest' in India. Disconnect immediately, never transfer funds, and report via 1930 or cybercrime.gov.in.",
    },
    {
        "id": "q2",
        "category": "phishing",
        "question": "Which URL is the MOST likely to be a phishing link targeting SBI customers?",
        "options": [
            "https://www.onlinesbi.sbi/",
            "https://sbi.co.in/",
            "http://sbi-kyc-verify-now.xyz/login?id=8932",
            "https://cybercrime.gov.in/",
        ],
        "correct_index": 2,
        "explanation": "It uses plain HTTP, a high-risk '.xyz' TLD, hyphenated brand keywords ('sbi-kyc-verify-now'), and phishing path keywords.",
    },
    {
        "id": "q3",
        "category": "fraud",
        "question": "A buyer on a classifieds site sends a QR code and says scanning it and entering your UPI PIN will deposit your refund. Is this safe?",
        "options": [
            "Yes, QR codes work both for sending and receiving money with a PIN",
            "No — entering your UPI PIN only authorizes money going OUT of your account",
            "Yes, if the buyer sends a screenshot first",
            "Only safe for amounts under ₹10,000",
        ],
        "correct_index": 1,
        "explanation": "You NEVER need to enter a UPI PIN or scan a QR code to receive money or a refund.",
    },
    {
        "id": "q4",
        "category": "apk",
        "question": "A WhatsApp message offers an 'RTO Challan.apk' file to check a traffic fine. What is the safest action?",
        "options": [
            "Install it quickly to avoid a penalty",
            "Forward it to friends to ask if it works",
            "Do not install APKs from chats; check official government portals directly",
            "Grant it Accessibility Service so it can fetch your details automatically",
        ],
        "correct_index": 2,
        "explanation": "Fake challan/KYC/wedding-invite APKs sent over WhatsApp often abuse SMS and Accessibility permissions to hijack banking apps.",
    },
    {
        "id": "q5",
        "category": "apk",
        "question": "Which Android permission combination is MOST concerning for a simple flashlight or calculator app?",
        "options": [
            "VIBRATE only",
            "READ_SMS + BIND_ACCESSIBILITY_SERVICE + INTERNET",
            "WAKE_LOCK only",
            "ACCESS_NETWORK_STATE only",
        ],
        "correct_index": 1,
        "explanation": "Reading SMS/OTPs combined with Accessibility control and Internet access is a hallmark of banking trojan behavior — far beyond what a utility app needs.",
    },
    {
        "id": "q6",
        "category": "india_reporting",
        "question": "What is India's official national helpline number to report financial cyber fraud quickly (golden hour)?",
        "options": [
            "1930",
            "1800-000-000",
            "1098",
            "1900",
        ],
        "correct_index": 0,
        "explanation": "Call 1930 immediately for online financial fraud, and file a formal report at https://cybercrime.gov.in/.",
    },
    {
        "id": "q7",
        "category": "phishing",
        "question": "Why should you treat shortened URLs (like bit.ly or tinyurl) in unexpected SMS messages with suspicion?",
        "options": [
            "They always contain viruses",
            "They hide the real destination domain until you open them",
            "They only work on Android phones",
            "They disable HTTPS on your browser",
        ],
        "correct_index": 1,
        "explanation": "URL shorteners mask the true domain, making it easy for attackers to conceal phishing sites or malicious APK downloads.",
    },
    {
        "id": "q8",
        "category": "digital_arrest",
        "question": "You receive a call saying a courier parcel in your name contains illegal items and you must 'verify' yourself on a WhatsApp video call. What should you do?",
        "options": [
            "Pay the clearance fee to avoid arrest",
            "Stay silent and share your bank account statement",
            "Hang up, check independently with the real courier company, and report the number",
            "Keep the scammer on hold for hours",
        ],
        "correct_index": 2,
        "explanation": "The 'seized FedEx/customs parcel' narrative is the most common opening script for Indian digital arrest scams.",
    },
    {
        "id": "q9",
        "category": "account_security",
        "question": "Which two-factor authentication (2FA) method is generally the strongest against SIM-swap and phishing attacks?",
        "options": [
            "Reusing the same password on two sites",
            "Security question like your pet's name",
            "Hardware security key / passkey or authenticator app (TOTP)",
            "SMS OTP only",
        ],
        "correct_index": 2,
        "explanation": "Passkeys/hardware keys are phishing-resistant, and authenticator apps are safer than SMS OTP against SIM swapping.",
    },
    {
        "id": "q10",
        "category": "apk",
        "question": "Which statement about static APK permission analysis is accurate?",
        "options": [
            "It proves with 100% certainty whether an app is malware",
            "It highlights suspicious permission risks, but cannot alone prove an APK is malware or safe",
            "Only paid apps ever request dangerous permissions",
            "An APK with HTTPS permission is automatically safe",
        ],
        "correct_index": 1,
        "explanation": "Static analysis identifies risk indicators and combinations, but legitimate apps may need sensitive permissions and malware can conceal dynamic payloads.",
    },
]

QUESTION_MAP = {q["id"]: q for q in QUIZ_QUESTIONS}


@router.get("/quiz")
def get_quiz_questions():
    return {
        "questions": [
            {
                "id": q["id"],
                "category": q["category"],
                "question": q["question"],
                "options": q["options"],
            }
            for q in QUIZ_QUESTIONS
        ]
    }


@router.post("/quiz/submit", response_model=QuizResultResponse, status_code=status.HTTP_201_CREATED)
def submit_quiz(
    payload: QuizSubmitRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not payload.answers:
        raise HTTPException(status_code=400, detail="No answers submitted.")

    score = 0
    total = len(QUIZ_QUESTIONS)
    review: list[dict[str, Any]] = []

    for q in QUIZ_QUESTIONS:
        chosen = payload.answers.get(q["id"])
        is_correct = chosen == q["correct_index"]
        if is_correct:
            score += 1
        review.append({
            "id": q["id"],
            "question": q["question"],
            "chosen_index": chosen,
            "correct_index": q["correct_index"],
            "is_correct": is_correct,
            "explanation": q["explanation"],
        })

    percentage = round((score / total) * 100)

    record = QuizResult(
        user_id=current_user.id,
        category=payload.category or "all",
        score=score,
        total_questions=total,
        percentage=percentage,
        answers_json=json.dumps(payload.answers),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return QuizResultResponse(
        id=record.id,
        category=record.category,
        score=record.score,
        total_questions=record.total_questions,
        percentage=record.percentage,
        review=review,
        created_at=record.created_at,
    )


@router.get("/quiz/history")
def get_quiz_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    results = (
        db.query(QuizResult)
        .filter(QuizResult.user_id == current_user.id)
        .order_by(QuizResult.created_at.desc())
        .limit(20)
        .all()
    )
    return [
        {
            "id": r.id,
            "category": r.category,
            "score": r.score,
            "total_questions": r.total_questions,
            "percentage": r.percentage,
            "created_at": r.created_at.isoformat(),
        }
        for r in results
    ]
