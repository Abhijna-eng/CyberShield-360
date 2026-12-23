# CyberShield 360 — AI-Powered Personal Cyber Threat Detection & Emergency Protection System

A full-stack personal cybersecurity web application built with **FastAPI**, **SQLAlchemy + MySQL** (with an opt-in SQLite development fallback), **Bootstrap 5**, **Google Gemini AI** (`google-genai`), **Androguard**, and **OCR** (`pytesseract` + `Pillow`).

## Modules Implemented
- **No login required** — the app opens on the Dashboard. Records made without login belong to one shared guest workspace. Login pages and `/api/auth` are kept but disabled in the UI. Run it on your own machine only.
- **AI Scam Detective** — Paste SMS/WhatsApp/email text or upload screenshots (OCR) for Low/Medium/High risk scoring, matched indicators, reasons, and safety actions (Gemini primary + deterministic Python fallback).
- **Phishing URL Scanner** — Safe static analysis only (never visits submitted URLs): IP host, missing HTTPS, shorteners, punycode, suspicious TLDs, subdomains, brand spoofing, phishing keywords, dangerous downloads, optional VirusTotal lookup.
- **Digital Arrest Emergency Mode** — Publicly accessible emergency playbook for India featuring helpline **1930**, direct link to **https://cybercrime.gov.in/**, red flags, and evidence checklist.
- **APK Safety Inspector** — Validated `.apk` upload, size cap, ZIP header check, SHA-256/MD5 hashes, Androguard metadata & permission extraction (with safe ZIP fallback), dangerous permission combinations, and clear static-analysis limitations notice.
- **Cyber AI Assistant** — Defensive cybersecurity chatbot powered by Gemini (`gemini-3.5-flash-lite`) when configured, with detailed rule-based fallback.
- **Personal Cyber Risk Dashboard** — 100% database-backed KPI cards, Chart.js visualizations, Personal Cyber Safety Score, and filterable scan history.
- **Incident Evidence Locker** — Private user-scoped incident records with optional evidence attachments, SHA-256 integrity hashes, secure downloads, and deletion.
- **Cybersecurity Awareness & Quiz** — Learning cards, interactive 10-question quiz, instant explanations, and saved score history.

## Project Structure
```text
CyberShield-360/
  backend/
    app/
      main.py, config.py, database.py, models.py, schemas.py, security.py
      routes/     (auth, scans, assistant, dashboard, incidents, awareness)
      services/   (gemini, scam_analyzer, phishing_analyzer, apk_analyzer, ocr, chatbot, virustotal)
    tests/test_api.py
    requirements.txt
    .env.example
  frontend/
    index.html, login.html, register.html, dashboard.html, scam-detective.html,
    phishing-scanner.html, digital-arrest.html, apk-inspector.html,
    assistant.html, evidence-locker.html, awareness.html
    css/styles.css
    js/api.js, js/layout.js
    assets/logo.svg
  database/schema.sql
  .gitignore
  README.md
```

## Quick Start in VS Code

### 1. Create Python Virtual Environment & Install Dependencies
```bash
cd CyberShield-360/backend
python -m venv .venv
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure MySQL Database
1. Start MySQL 8.0+ and run `database/schema.sql` (via MySQL Workbench or CLI):
   ```bash
   mysql -u root -p < ../database/schema.sql
   ```
2. Copy `.env.example` to `.env` inside `backend/`:
   ```bash
   cp .env.example .env
   ```
3. Update `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, and generate a strong `SECRET_KEY`.
4. *(Optional)* Add `GEMINI_API_KEY` (uses `gemini-3.5-flash-lite`), `VIRUSTOTAL_API_KEY`, and install **Tesseract OCR** (set `TESSERACT_CMD` on Windows if not on `PATH`).

> If MySQL is unreachable the server stops with an error naming the settings to fix. For development without MySQL, set `ALLOW_SQLITE_FALLBACK=true` in `.env`; the status badge then says SQLite.

### 3. Run the Application
```bash
cd CyberShield-360/backend
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- **Web App**: http://127.0.0.1:8000/
- **Swagger API Docs**: http://127.0.0.1:8000/docs
- **Health Check**: http://127.0.0.1:8000/api/health

## Running Automated Tests
```bash
cd CyberShield-360/backend
pytest -v
```

## API Endpoints Overview
- `GET /api/health` — Backend, DB, Gemini, OCR, VirusTotal & Androguard status
- `POST /api/auth/register` | `POST /api/auth/login` | `GET /api/auth/me` | `POST /api/auth/logout`
- `POST /api/scans/message` | `POST /api/scans/screenshot` | `POST /api/scans/url` | `POST /api/scans/apk` | `GET /api/scans/history` | `GET /api/scans/history/{id}` | `DELETE /api/scans/history`
- `GET /api/assistant/topics` | `POST /api/assistant/chat`
- `GET /api/dashboard/stats`
- `GET /api/incidents` | `POST /api/incidents` | `GET /api/incidents/{id}/evidence` | `DELETE /api/incidents/{id}`
- `GET /api/awareness/quiz` | `POST /api/awareness/quiz/submit` | `GET /api/awareness/quiz/history`
