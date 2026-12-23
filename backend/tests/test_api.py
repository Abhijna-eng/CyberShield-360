"""Comprehensive deterministic API integration tests for CyberShield 360."""
from __future__ import annotations

import io
import os
import zipfile

os.environ["DATABASE_URL"] = "sqlite:///./test_cybershield360.db"
os.environ["GEMINI_API_KEY"] = ""
os.environ["VIRUSTOTAL_API_KEY"] = ""

import pytest
from fastapi.testclient import TestClient

from app.database import Base, engine
from app.main import app


@pytest.fixture(scope="module")
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as c:
        yield c
    Base.metadata.drop_all(bind=engine)
    for p in ("./test_cybershield360.db",):
        if os.path.exists(p):
            os.remove(p)


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_sample_apk_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        manifest = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<manifest package="com.fake.challan.app">'
            '<uses-permission android:name="android.permission.INTERNET"/>'
            '<uses-permission android:name="android.permission.READ_SMS"/>'
            '<uses-permission android:name="android.permission.RECEIVE_SMS"/>'
            '<uses-permission android:name="android.permission.BIND_ACCESSIBILITY_SERVICE"/>'
            '<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>'
            '<uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>'
            "</manifest>"
        )
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
    return buf.getvalue()


def test_health_and_frontend_pages(client: TestClient):
    r = client.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["gemini_configured"] is False
    assert data["database_backend"] == "sqlite"

    for page in ("/", "/login.html", "/register.html", "/dashboard.html", "/scam-detective.html",
                 "/phishing-scanner.html", "/digital-arrest.html", "/apk-inspector.html",
                 "/assistant.html", "/evidence-locker.html", "/awareness.html", "/docs"):
        resp = client.get(page)
        assert resp.status_code == 200, f"Failed to serve {page}"


def test_auth_and_isolation_flow(client: TestClient):
    # Protected endpoint requires auth
    assert client.get("/api/dashboard/stats").status_code == 200  # guest mode

    # Register user 1
    r1 = client.post("/api/auth/register", json={
        "full_name": "Alice Test",
        "email": "alice@example.com",
        "password": "StrongPassword123!",
    })
    assert r1.status_code == 201
    token1 = r1.json()["access_token"]

    # Duplicate email rejected
    dup = client.post("/api/auth/register", json={
        "full_name": "Alice Dup",
        "email": "alice@example.com",
        "password": "StrongPassword123!",
    })
    assert dup.status_code == 409

    # Wrong password rejected
    bad = client.post("/api/auth/login", json={
        "email": "alice@example.com",
        "password": "WrongPassword!",
    })
    assert bad.status_code == 401

    # Valid login + /me
    login = client.post("/api/auth/login", json={
        "email": "alice@example.com",
        "password": "StrongPassword123!",
    })
    assert login.status_code == 200
    me = client.get("/api/auth/me", headers=_auth_header(token1))
    assert me.status_code == 200
    assert me.json()["email"] == "alice@example.com"

    # Register user 2 for privacy tests
    r2 = client.post("/api/auth/register", json={
        "full_name": "Bob Test",
        "email": "bob@example.com",
        "password": "StrongPassword456!",
    })
    assert r2.status_code == 201
    token2 = r2.json()["access_token"]

    # --- Scam Message Analysis ---
    high_msg = client.post(
        "/api/scans/message",
        headers=_auth_header(token1),
        json={"message": "URGENT: CBI Officer here. You are under DIGITAL ARREST for money laundering. Transfer Rs 50,000 via UPI and share OTP immediately! http://bit.ly/cbi-pay"},
    )
    assert high_msg.status_code == 201
    hm = high_msg.json()
    assert hm["risk_level"] == "High"
    assert hm["risk_score"] >= 60
    assert hm["analysis_source"] == "deterministic-fallback"

    low_msg = client.post(
        "/api/scans/message",
        headers=_auth_header(token1),
        json={"message": "Hi team, the lab submission deadline is Friday at 5 PM."},
    )
    assert low_msg.status_code == 201
    assert low_msg.json()["risk_level"] == "Low"

    # --- Screenshot upload validation (invalid ext rejected) ---
    bad_img = client.post(
        "/api/scans/screenshot",
        headers=_auth_header(token1),
        files={"file": ("malware.exe", b"MZ123", "application/octet-stream")},
    )
    assert bad_img.status_code == 400

    # Screenshot with manual fallback text works even without tesseract
    from PIL import Image
    img_buf = io.BytesIO()
    Image.new("RGB", (60, 20), color=(255, 255, 255)).save(img_buf, format="PNG")
    shot = client.post(
        "/api/scans/screenshot",
        headers=_auth_header(token1),
        files={"file": ("chat.png", img_buf.getvalue(), "image/png")},
        data={"manual_text": "Your SBI KYC expired! Share OTP immediately."},
    )
    assert shot.status_code == 201
    assert shot.json()["risk_level"] in ("Medium", "High")

    # --- Phishing URL Scanner ---
    bad_url = client.post(
        "/api/scans/url",
        headers=_auth_header(token1),
        json={"url": "http://192.168.1.50/sbi-kyc-login/update.apk"},
    )
    assert bad_url.status_code == 201
    assert bad_url.json()["risk_level"] == "High"
    assert bad_url.json()["uses_https"] is False

    good_url = client.post(
        "/api/scans/url",
        headers=_auth_header(token1),
        json={"url": "https://cybercrime.gov.in/"},
    )
    assert good_url.status_code == 201
    assert good_url.json()["risk_level"] == "Low"
    assert good_url.json()["uses_https"] is True

    # --- APK Safety Inspector ---
    bad_ext = client.post(
        "/api/scans/apk",
        headers=_auth_header(token1),
        files={"file": ("notes.txt", b"hello", "text/plain")},
    )
    assert bad_ext.status_code == 400

    bad_magic = client.post(
        "/api/scans/apk",
        headers=_auth_header(token1),
        files={"file": ("fake.apk", b"not-a-zip-file", "application/octet-stream")},
    )
    assert bad_magic.status_code == 400

    apk_res = client.post(
        "/api/scans/apk",
        headers=_auth_header(token1),
        files={"file": ("challan.apk", _make_sample_apk_bytes(), "application/vnd.android.package-archive")},
    )
    assert apk_res.status_code == 201
    apk = apk_res.json()
    assert apk["risk_level"] == "High"
    assert len(apk["sha256_hash"]) == 64
    assert len(apk["dangerous_permissions"]) >= 4
    assert len(apk["suspicious_combos"]) >= 2
    assert "cannot prove" in apk["limitations_note"].lower()

    # --- Chatbot fallback ---
    chat = client.post(
        "/api/assistant/chat",
        headers=_auth_header(token1),
        json={"message": "What should I do if someone threatens me with digital arrest?"},
    )
    assert chat.status_code == 200
    assert "1930" in chat.json()["reply"]
    assert "cybercrime.gov.in" in chat.json()["reply"]

    # --- Incident Evidence Locker + cross-user privacy ---
    inc = client.post(
        "/api/incidents",
        headers=_auth_header(token1),
        data={
            "title": "Fake CBI Call",
            "incident_type": "digital_arrest",
            "severity": "High",
            "description": "Caller demanded transfer to safe account.",
            "suspicious_url": "http://fake-cbi.xyz/pay",
        },
        files={"file": ("notes.txt", b"Call log evidence 12345", "text/plain")},
    )
    assert inc.status_code == 201
    inc_id = inc.json()["id"]
    assert inc.json()["has_attachment"] is True
    assert len(inc.json()["evidence_sha256"]) == 64

    # Bob CANNOT list, download, or delete Alice's incident
    assert client.get("/api/incidents", headers=_auth_header(token2)).json() == []
    assert client.get(f"/api/incidents/{inc_id}/evidence", headers=_auth_header(token2)).status_code == 404
    assert client.delete(f"/api/incidents/{inc_id}", headers=_auth_header(token2)).status_code == 404

    # Alice CAN download and delete her own incident
    dl = client.get(f"/api/incidents/{inc_id}/evidence", headers=_auth_header(token1))
    assert dl.status_code == 200
    assert dl.content == b"Call log evidence 12345"

    # --- Quiz ---
    qz = client.get("/api/awareness/quiz")
    assert qz.status_code == 200
    assert len(qz.json()["questions"]) == 10

    answers = {
        "q1": 1, "q2": 2, "q3": 1, "q4": 2, "q5": 1,
        "q6": 0, "q7": 1, "q8": 2, "q9": 2, "q10": 1,
    }
    sub = client.post(
        "/api/awareness/quiz/submit",
        headers=_auth_header(token1),
        json={"category": "all", "answers": answers},
    )
    assert sub.status_code == 201
    assert sub.json()["score"] == 10
    assert sub.json()["percentage"] == 100

    # --- Dashboard DB accuracy ---
    stats = client.get("/api/dashboard/stats", headers=_auth_header(token1)).json()
    assert stats["total_scans"] == 6  # 2 msg + 1 screenshot + 2 url + 1 apk
    assert stats["phishing_scans"] == 2
    assert stats["apk_scans"] == 1
    assert stats["message_scans"] == 3
    assert stats["incidents_saved"] == 1
    assert stats["quizzes_completed"] == 1
    assert stats["best_quiz_score"] == 100

    # Bob's dashboard is empty (strictly isolated)
    bob_stats = client.get("/api/dashboard/stats", headers=_auth_header(token2)).json()
    assert bob_stats["total_scans"] == 0
    assert bob_stats["incidents_saved"] == 0

    # Clean up Alice's incident
    assert client.delete(f"/api/incidents/{inc_id}", headers=_auth_header(token1)).status_code == 200

    # Logout endpoint
    assert client.post("/api/auth/logout", headers=_auth_header(token1)).status_code == 200


def test_guest_flow(client: TestClient):
    r = client.post("/api/scans/message", json={"message": "CBI officer: you are under digital arrest, transfer money now", "category": "digital_arrest"})
    assert r.status_code == 201 and r.json()["risk_level"] == "High"
    assert client.post("/api/scans/url", json={"url": "https://paypa1.com"}).json()["risk_level"] == "High"
    assert client.post("/api/scans/url", json={"url": "not a url"}).status_code == 422
    assert client.post("/api/scans/message", json={"message": "Never share your OTP with anyone."}).json()["risk_level"] == "Low"
    assert client.post("/api/scans/apk", files={"file": ("x.apk", b"nope")}).status_code == 400
    items = client.get("/api/scans/history").json()
    report = client.get(f"/api/scans/history/{items[-1]['id']}").json()
    assert report["report"]["indicators"]
    assert client.get("/api/dashboard/stats").json()["threat_categories"]
    assert client.delete("/api/scans/history").json()["deleted"] == len(items)
    assert client.get("/api/scans/history").json() == []
    for page in ("history", "safety", "about"):
        assert client.get(f"/{page}.html").status_code == 200
