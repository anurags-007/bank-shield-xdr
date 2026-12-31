"""Phase 11 Automated Playwright E2E Browser Suite against live FastAPI + Built React UI."""

import os
import socket
import threading
import time
from pathlib import Path

import pyotp
import pytest
import uvicorn
from playwright.sync_api import sync_playwright
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import QueuePool

import app.enterprise.observability_dr_devsecops as obs_mod
import app.enterprise.zero_trust_crypto_privacy as zt_mod
import app.forensics.vault_engine as vault_mod
from app.core.database import Base, get_db
from app.core.security import generate_totp_secret
from app.core.seed import seed_rbac_and_users
from app.models.iam import User

CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIST = ROOT / "frontend" / "dist"
EVIDENCE_DIR = ROOT / "release" / "playwright-evidence"
PW_TEST_PASS = "Playwright!Synthetic#2026"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.skipif(
    not Path(CHROME_PATH).exists() or not FRONTEND_DIST.exists(),
    reason="Requires installed Google Chrome and built frontend/dist bundle.",
)
def test_playwright_end_to_end_banking_siem_soar_compliance_dr_and_auth_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Section 19: Full browser workflows with traces, screenshots, and real API assertions."""
    out_dir = (
        EVIDENCE_DIR
        if os.getenv("BSX_UPDATE_SCREENSHOTS") == "1"
        else tmp_path / "playwright-evidence"
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setitem(globals(), "EVIDENCE_DIR", out_dir)
    monkeypatch.setattr(vault_mod, "VAULT_ROOT", tmp_path / "vault")
    monkeypatch.setattr(zt_mod, "ANCHOR_ROOT", tmp_path / "anchors")
    monkeypatch.setattr(obs_mod, "BACKUP_ROOT", tmp_path / "backups")
    monkeypatch.setattr(obs_mod, "DR_ISOLATED_ROOT", tmp_path / "dr")

    db_file = tmp_path / "pw_e2e.db"
    eng = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
        poolclass=QueuePool,
        pool_size=20,
        max_overflow=20,
    )

    @event.listens_for(eng, "connect")
    def _pragmas(dbapi_conn, _):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=15000")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.close()

    Base.metadata.create_all(bind=eng)
    Sess = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

    with Sess() as s:
        seed_rbac_and_users(s, demo_password=PW_TEST_PASS)
        # Enroll TOTP on auditor for MFA login verification test
        from app.core.mfa_crypto import encrypt_mfa_secret

        aud = s.execute(select(User).where(User.email == "auditor@bankshield.local")).scalar_one()
        aud_secret = generate_totp_secret()
        aud.mfa_secret = encrypt_mfa_secret(s, user_id=aud.id, plaintext_secret=aud_secret)
        aud.mfa_enabled = True
        s.commit()

    from fastapi.staticfiles import StaticFiles

    from app.main import create_app

    app = create_app()

    def _ovr():
        db = Sess()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _ovr
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIST), html=True), name="spa")

    port = _free_port()
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)

    base_url = f"http://127.0.0.1:{port}"
    console_errors: list[str] = []
    server_500s: list[str] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROME_PATH, headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 840})
            context.tracing.start(screenshots=True, snapshots=True)
            page = context.new_page()
            page_errors: list[str] = []
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text)
                if msg.type == "error" and "401" not in msg.text and "403" not in msg.text
                else None,
            )
            page.on(
                "response",
                lambda resp: server_500s.append(f"{resp.status} {resp.url}")
                if resp.status >= 500
                else None,
            )

            # 1. Login rejection & valid admin login
            page.goto(base_url, wait_until="networkidle")
            page.fill('input[type="email"]', "soc.admin@bankshield.local")
            page.fill('input[type="password"]', "WrongPassword!999")
            page.click('button[type="submit"]')
            page.wait_for_timeout(400)
            assert page.locator('input[type="email"]').is_visible()

            page.fill('input[type="password"]', PW_TEST_PASS)
            page.click('button[type="submit"]')
            page.wait_for_selector("text=SOC Command Center", timeout=10000)
            page.screenshot(path=str(EVIDENCE_DIR / "01-command-center.png"))

            # 2. Traverse key banking, SIEM, fraud, graph, SOAR, compliance & DR views
            nav_targets = [
                ("Banking Overview", "Virtual Banking Overview"),
                ("Maker-Checker Queue", "Maker-Checker"),
                ("Security Alerts", "Security Alerts"),
                ("Fraud Intelligence", "Fraud"),
                ("Mule Account Graph", "Mule"),
                ("Incident Management", "Incident"),
                ("Response Approvals", "Response"),
                ("CISO & Enterprise GRC", "Enterprise Compliance"),
                ("Observability, DR & SBOM", "Observability"),
            ]
            for btn_label, expected_heading in nav_targets:
                page.get_by_role("button", name=btn_label, exact=False).first.click()
                page.wait_for_selector(f"text={expected_heading}", timeout=10000)
                page.wait_for_timeout(200)

            page.screenshot(path=str(EVIDENCE_DIR / "02-observability-dr.png"))

            # Trigger Backup button in UI & confirm real backend state
            page.get_by_role("button", name="Create Backup").click()
            page.wait_for_selector("text=Created AES-256-GCM Backup", timeout=10000)
            page.screenshot(path=str(EVIDENCE_DIR / "03-backup-created.png"))

            # 3. Logout + MFA Login + Auditor Read-Only enforcement
            page.get_by_role("button", name="Logout").click()
            page.wait_for_selector('input[type="email"]', timeout=10000)

            page.fill('input[type="email"]', "auditor@bankshield.local")
            page.fill('input[type="password"]', PW_TEST_PASS)
            page.click('button[type="submit"]')
            page.wait_for_selector("#totp", timeout=10000)
            page.fill("#totp", pyotp.TOTP(aud_secret).now())
            page.click('button[type="submit"]')
            page.wait_for_selector("text=Simulation Mode", timeout=10000)
            page.get_by_role("button", name="Command Center").click()
            page.wait_for_selector("text=SOC Command Center", timeout=10000)
            page.screenshot(path=str(EVIDENCE_DIR / "04-auditor-mfa-login.png"))

            # Verify auditor cannot enqueue async worker jobs via backend API from browser session
            aud_resp = page.evaluate(
                """async () => {
                    const tok =
                        sessionStorage.getItem("bankshield_access_token") ||
                        localStorage.getItem("bankshield_access_token") ||
                        "";
                    const hdrs = {
                        "Content-Type": "application/json",
                        "Authorization": "Bearer " + tok,
                    };
                    const r = await fetch("/api/v1/system/jobs/enqueue", {
                        method: "POST",
                        headers: hdrs,
                        body: JSON.stringify({job_type: "THREAT_INTEL_ENRICH"})
                    });
                    return r.status;
                }"""
            )
            assert aud_resp in (401, 403)

            context.tracing.stop(path=str(EVIDENCE_DIR / "playwright-trace.zip"))
            browser.close()
    finally:
        srv.should_exit = True
        th.join(timeout=5)
        eng.dispose()

    assert page_errors == [], f"Uncaught page errors observed: {page_errors}"
    assert console_errors == [], f"Console errors observed: {console_errors}"
    assert server_500s == [], f"HTTP 5xx errors observed: {server_500s}"
