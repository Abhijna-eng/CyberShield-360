"""CyberShield 360 FastAPI Application Entry Point."""
from __future__ import annotations

import logging
import shutil
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .config import FRONTEND_DIR, settings
from .database import ACTIVE_DB_BACKEND, init_db
from .routes import assistant, auth, awareness, dashboard, incidents, scans

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="CyberShield 360 API",
    description="AI-Powered Personal Cyber Threat Detection and Emergency Protection System",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.ALLOWED_HOSTS)

# Register API routers
app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(assistant.router)
app.include_router(dashboard.router)
app.include_router(incidents.router)
app.include_router(awareness.router)


@app.get("/api/health", tags=["System"])
def health_check():
    tesseract_ok = bool(settings.TESSERACT_CMD or shutil.which("tesseract"))
    try:
        import androguard  # noqa: F401
        androguard_ok = True
    except ImportError:
        androguard_ok = False
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "database_backend": ACTIVE_DB_BACKEND,
        "gemini_configured": bool(settings.GEMINI_API_KEY),
        "virustotal_configured": bool(settings.VIRUSTOTAL_API_KEY),
        "tesseract_ocr_available": tesseract_ok,
        "androguard_available": androguard_ok,
    }


# Serve static frontend assets seamlessly on the same origin
if FRONTEND_DIR.exists():
    for folder in ("css", "js", "assets"):
        sub = FRONTEND_DIR / folder
        if sub.exists():
            app.mount(f"/{folder}", StaticFiles(directory=str(sub)), name=folder)

    @app.get("/", include_in_schema=False)
    def serve_index():
        return FileResponse(str(FRONTEND_DIR / "dashboard.html"))

    @app.get("/{page_name}", include_in_schema=False)
    def serve_html_page(page_name: str):
        # Prevent path traversal and serve only explicit .html pages in frontend/
        if "/" in page_name or "\\" in page_name or ".." in page_name:
            return FileResponse(str(FRONTEND_DIR / "index.html"))
        candidate = FRONTEND_DIR / page_name
        if candidate.is_file() and candidate.suffix == ".html":
            return FileResponse(str(candidate))
        html_candidate = FRONTEND_DIR / f"{page_name}.html"
        if html_candidate.is_file():
            return FileResponse(str(html_candidate))
        return FileResponse(str(FRONTEND_DIR / "index.html"))
