"""SQLAlchemy engine and session management (MySQL primary, optional SQLite fallback)."""
from __future__ import annotations

import logging
from sqlalchemy import create_engine, text
from sqlalchemy.orm import declarative_base, sessionmaker

from .config import settings

logger = logging.getLogger("cybershield360.db")

Base = declarative_base()
ACTIVE_DB_BACKEND = "mysql"


def _build_engine():
    global ACTIVE_DB_BACKEND
    # Respect explicit SQLite URLs directly (useful for testing)
    target_url = settings.database_url
    if target_url.startswith("sqlite"):
        ACTIVE_DB_BACKEND = "sqlite"
        return create_engine(target_url, connect_args={"check_same_thread": False})

    try:
        eng = create_engine(target_url, pool_pre_ping=True, pool_recycle=1800, connect_args={"connect_timeout": 4})
        with eng.connect() as conn:
            conn.execute(text("SELECT 1"))
        ACTIVE_DB_BACKEND = "mysql"
        logger.info("Connected to MySQL database successfully.")
        return eng
    except Exception as exc:
        if not settings.ALLOW_SQLITE_FALLBACK:
            raise RuntimeError(
                f"MySQL connection failed: {exc}\nSet DB_HOST, DB_PORT, DB_NAME, DB_USER and DB_PASSWORD in "
                "backend/.env, or set ALLOW_SQLITE_FALLBACK=true to use a local SQLite file for development."
            ) from exc
        logger.warning("MySQL unavailable (%s). USING SQLITE DEVELOPMENT FALLBACK at %s", exc, settings.SQLITE_PATH)

    ACTIVE_DB_BACKEND = "sqlite"
    sqlite_url = f"sqlite:///{settings.SQLITE_PATH}"
    return create_engine(sqlite_url, connect_args={"check_same_thread": False})


engine = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    from . import models  # noqa: F401
    Base.metadata.create_all(bind=engine)
