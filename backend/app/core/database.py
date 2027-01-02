"""SQLAlchemy 2.0 database engine, session management, and declarative Base."""

from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import QueuePool

from app.core.config import get_settings


class Base(DeclarativeBase):
    """Declarative base for all BANK-SHIELD XDR SQLAlchemy models."""


def build_engine(database_url: str | None = None) -> Engine:
    settings = get_settings()
    settings.ensure_sqlite_dir()
    url = database_url or settings.resolved_database_url
    connect_args: dict[str, Any] = {}
    engine_kwargs: dict[str, Any] = {"future": True, "pool_pre_ping": True}

    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30.0
        engine_kwargs["connect_args"] = connect_args
        if ":memory:" not in url:
            # Reuse WAL-mode SQLite connections via sized QueuePool to avoid per-request
            # file-open + PRAGMA overhead while preventing 50-worker pool exhaustion.
            engine_kwargs["poolclass"] = QueuePool
            engine_kwargs["pool_size"] = 30
            engine_kwargs["max_overflow"] = 40
            engine_kwargs["pool_timeout"] = 30
    else:
        engine_kwargs["pool_size"] = 20
        engine_kwargs["max_overflow"] = 30

    eng = create_engine(url, **engine_kwargs)

    if url.startswith("sqlite"):

        @event.listens_for(eng, "connect")
        def _set_sqlite_pragma(dbapi_connection: Any, _: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=15000")
            if ":memory:" not in url:
                cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    return eng


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """Yield a transactional SQLAlchemy session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
