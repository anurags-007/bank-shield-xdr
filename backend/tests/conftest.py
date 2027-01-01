"""Pytest fixtures for BANK-SHIELD XDR Phase 1."""

import os
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

# Ensure deterministic test environment before importing app modules
os.environ["APP_ENV"] = "testing"
os.environ["DEPLOYMENT_PROFILE"] = "profile-a-lightweight"
os.environ["OPERATING_MODE"] = "SIMULATION"
os.environ["VALKEY_URL"] = ""
os.environ["JWT_SECRET_KEY"] = "pytest-ephemeral-signing-key-at-least-32-chars-long"
os.environ["MAX_LOGIN_ATTEMPTS"] = "3"

from app.core.config import get_settings  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402
from app.main import create_app  # noqa: E402

get_settings.cache_clear()

TEST_DEMO_PASSWORD = "TestSynthetic!Password#2026"


@pytest.fixture()
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    db_file = tmp_path / "test_bankshield.db"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = TestingSessionLocal()
    seed_rbac_and_users(session, demo_password=TEST_DEMO_PASSWORD)
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    app = create_app()

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
