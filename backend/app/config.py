"""Application configuration loaded from environment variables."""
from __future__ import annotations

import os
import secrets
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = BASE_DIR.parent
FRONTEND_DIR = ROOT_DIR / "frontend"

load_dotenv(BASE_DIR / ".env")
load_dotenv(ROOT_DIR / ".env")


class Settings:
    APP_NAME: str = os.getenv("APP_NAME", "CyberShield 360")
    SECRET_KEY: str = os.getenv("SECRET_KEY") or secrets.token_urlsafe(48)
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))

    CORS_ORIGINS: list[str] = [
        o.strip() for o in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:8000,http://127.0.0.1:8000,http://localhost:5500,http://127.0.0.1:5500",
        ).split(",") if o.strip()
    ]

    ALLOWED_HOSTS: list[str] = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "127.0.0.1,localhost,testserver").split(",") if h.strip()]

    DB_HOST: str = os.getenv("DB_HOST", "127.0.0.1")
    DB_PORT: str = os.getenv("DB_PORT", "3306")
    DB_NAME: str = os.getenv("DB_NAME", "cybershield360")
    DB_USER: str = os.getenv("DB_USER", "root")
    DB_PASSWORD: str = os.getenv("DB_PASSWORD", "")
    _RAW_DB_URL: str = os.getenv("DATABASE_URL", "").strip()

    ALLOW_SQLITE_FALLBACK: bool = os.getenv("ALLOW_SQLITE_FALLBACK", "false").lower() in ("1", "true", "yes")
    SQLITE_PATH: str = os.getenv("SQLITE_PATH", str(BASE_DIR / "cybershield360.db"))

    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

    MAX_APK_SIZE_BYTES: int = int(os.getenv("MAX_APK_SIZE_MB", "25")) * 1024 * 1024
    MAX_IMAGE_SIZE_BYTES: int = int(os.getenv("MAX_IMAGE_SIZE_MB", "8")) * 1024 * 1024
    MAX_EVIDENCE_SIZE_BYTES: int = int(os.getenv("MAX_EVIDENCE_SIZE_MB", "10")) * 1024 * 1024
    UPLOAD_DIR: Path = Path(os.getenv("UPLOAD_DIR", str(BASE_DIR / "uploads"))).resolve()
    TESSERACT_CMD: str = os.getenv("TESSERACT_CMD", "").strip()

    @property
    def database_url(self) -> str:
        if self._RAW_DB_URL:
            return self._RAW_DB_URL
        from urllib.parse import quote_plus
        pwd = quote_plus(self.DB_PASSWORD)
        user = quote_plus(self.DB_USER)
        return f"mysql+pymysql://{user}:{pwd}@{self.DB_HOST}:{self.DB_PORT}/{self.DB_NAME}?charset=utf8mb4"


settings = Settings()
settings.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
(settings.UPLOAD_DIR / "evidence").mkdir(parents=True, exist_ok=True)
(settings.UPLOAD_DIR / "screenshots").mkdir(parents=True, exist_ok=True)
(settings.UPLOAD_DIR / "apks").mkdir(parents=True, exist_ok=True)
