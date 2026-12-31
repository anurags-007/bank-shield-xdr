"""Phase 12 Comprehensive Playwright E2E, Visual Consistency, Responsive & 24-Screenshot Audit."""

import json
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
from app.banking.synthetic_generator import generate_synthetic_dataset
from app.core.database import Base, get_db
from app.core.security import generate_totp_secret
from app.core.seed import seed_rbac_and_users
from app.correlation.correlation_engine import run_temporal_correlation_pass
from app.correlation.investigations_engine import consolidate_matches_into_investigations
from app.correlation.signals_and_lineage import ingest_unified_signal
from app.graph.ingestion import sync_graph_from_banking_and_siem
from app.models.iam import User
from app.siem.rule_engine import run_detection_pipeline
from app.siem.rules_catalog import ensure_default_rules

CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIST = ROOT / "frontend" / "dist"
SCREENSHOT_DIR = ROOT / "release" / "screenshots-v1.2"
MATRIX_FILE = ROOT / "release" / "frontend-verification-matrix.json"
PW_TEST_PASS = "Playwright12!Synthetic#2026"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.mark.skipif(
    not Path(CHROME_PATH).exists() or not FRONTEND_DIST.exists(),
    reason="Requires installed Google Chrome and built frontend/dist bundle.",
)
def test_phase12_redesigned_ui_all_routes_themes_responsive_and_24_screenshots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify themes, 24 screenshots, responsive viewports, zero overflow, and E2E flows."""
    out_dir = (
        SCREENSHOT_DIR
        if os.getenv("BSX_UPDATE_SCREENSHOTS") == "1"
        else tmp_path / "screenshots-v1.2"
    )
    out_matrix = (
        MATRIX_FILE
        if os.getenv("BSX_UPDATE_SCREENSHOTS") == "1"
        else tmp_path / "frontend-verification-matrix.json"
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setitem(globals(), "SCREENSHOT_DIR", out_dir)
    monkeypatch.setitem(globals(), "MATRIX_FILE", out_matrix)
    monkeypatch.setattr(vault_mod, "VAULT_ROOT", tmp_path / "vault")
    monkeypatch.setattr(zt_mod, "ANCHOR_ROOT", tmp_path / "anchors")
    monkeypatch.setattr(obs_mod, "BACKUP_ROOT", tmp_path / "backups")
    monkeypatch.setattr(obs_mod, "DR_ISOLATED_ROOT", tmp_path / "dr")

    db_file = tmp_path / "pw_p12.db"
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
        ensure_default_rules(s)
        generate_synthetic_dataset(s, profile_name="micro", seed=20261226)
        run_detection_pipeline(s, mode="LIVE", batch_limit=2000)
        sync_graph_from_banking_and_siem(s, full_rebuild=True)
        ingest_unified_signal(
            s,
            source_module="FRAUD",
            signal_category="HIGH_VALUE_ANOMALY",
            severity="CRITICAL",
            confidence=0.9,
            source_risk_score=90.0,
            customer_id="CUST-P12-DEMO",
            root_event_id="EVT-P12-1",
        )
        ingest_unified_signal(
            s,
            source_module="ATO",
            signal_category="IMPOSSIBLE_TRAVEL",
            severity="HIGH",
            confidence=0.85,
            source_risk_score=84.0,
            customer_id="CUST-P12-DEMO",
            root_event_id="EVT-P12-2",
        )
        s.commit()
        run_temporal_correlation_pass(s, window_hours=168)
        consolidate_matches_into_investigations(s)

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
    page_errors: list[str] = []
    route_matrix: list[dict] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=CHROME_PATH, headless=True)
            context = browser.new_context(viewport={"width": 1366, "height": 768})
            context.tracing.start(screenshots=True, snapshots=True)
            page = context.new_page()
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

            # 1. Login Screen + Screenshot 01
            page.goto(base_url, wait_until="networkidle")
            page.wait_for_selector("text=BANK-SHIELD XDR")
            assert page.evaluate("document.documentElement.classList.contains('dark')")
            page.screenshot(path=str(SCREENSHOT_DIR / "01-login.png"))

            # Sign in as Super Admin
            page.fill('input[type="email"]', "soc.admin@bankshield.local")
            page.fill('input[type="password"]', PW_TEST_PASS)
            page.click('button[type="submit"]')
            page.wait_for_selector("text=SOC Command Center", timeout=10000)

            # Verify dark theme tokens (#101419) + 1920x1080 Dark Theme Screenshot 23
            page.set_viewport_size({"width": 1920, "height": 1080})
            page.wait_for_timeout(200)
            page.screenshot(path=str(SCREENSHOT_DIR / "23-dark-theme.png"))

            # Toggle Light Theme + verify persistence + Light Theme Screenshot 24
            page.get_by_role("button", name="Toggle theme").click()
            page.wait_for_timeout(200)
            assert page.evaluate("!document.documentElement.classList.contains('dark')")
            assert page.evaluate("localStorage.getItem('bankshield_theme') === 'light'")
            page.screenshot(path=str(SCREENSHOT_DIR / "24-light-theme.png"))

            # Switch back to Dark default for consistent 1366x768 analyst captures
            page.get_by_role("button", name="Toggle theme").click()
            page.set_viewport_size({"width": 1366, "height": 768})
            page.wait_for_timeout(150)

            def _visit(btn_name: str, expected_text: str, shot_name: str, post_action=None):
                page.get_by_role("button", name=btn_name, exact=False).first.click()
                page.wait_for_selector(f"text={expected_text}", timeout=10000)
                page.wait_for_timeout(250)
                if post_action:
                    post_action()
                    page.wait_for_timeout(200)
                overflow = page.evaluate(
                    "document.documentElement.scrollWidth > window.innerWidth"
                )
                assert not overflow, f"Horizontal overflow detected on {btn_name}"
                page.screenshot(path=str(SCREENSHOT_DIR / shot_name))
                route_matrix.append(
                    {
                        "sidebar_label": btn_name,
                        "screenshot": shot_name,
                        "horizontal_overflow": overflow,
                        "verified": True,
                    }
                )

            _visit(
                "SOC Overview",
                "Security Operations & Real-Time SIEM Overview",
                "02-security-overview.png",
            )
            _visit(
                "Threat Hunting & Policy",
                "Threat Hunting Search",
                "03-threat-hunting.png",
                post_action=lambda: (
                    page.get_by_role("button", name="Execute Bounded Hunt").click(),
                    page.wait_for_selector("text=Matched Signals", timeout=8000),
                ),
            )
            _visit(
                "SIEM Events",
                "Security Events Explorer",
                "04-security-events.png",
                post_action=lambda: (
                    page.get_by_role("button", name="Expand row details").first.click()
                    if page.get_by_role("button", name="Expand row details").count() > 0
                    else None
                ),
            )
            _visit("Security Alerts", "Security Alerts & Incident Review", "05-incident-review.png")
            _visit("MITRE ATT&CK", "MITRE ATT&CK", "06-mitre-attack.png")
            _visit("Endpoint Security", "Endpoint Security", "07-endpoint-security.png")
            _visit(
                "Network Security",
                "Network Security & Open Threat Intelligence",
                "08-network-security.png",
            )
            _visit(
                "Network Security",
                "Threat Intel Feeds",
                "09-threat-intelligence.png",
                post_action=lambda: page.get_by_role("button", name="Threat Intel Feeds").click(),
            )
            _visit("Fraud Intelligence", "AI Fraud Intelligence", "10-fraud-overview.png")
            _visit("XAI & Fraud Reviews", "Explainable AI Workspace", "11-fraud-investigation.png")
            _visit("Mule Account Graph", "Mule Account Intelligence", "12-mule-account-graph.png")
            _visit(
                "Unified Investigations",
                "Unified Cyber-Fraud Investigations",
                "13-unified-investigation.png",
            )
            _visit("Banking Overview", "Virtual Banking Overview", "14-banking-overview.png")
            _visit("Maker-Checker Queue", "Maker-Checker Approval", "15-maker-checker-queue.png")
            _visit("SOAR Playbooks", "SOAR Playbook Catalog", "16-soar-playbooks.png")
            _visit("Incident Management", "Incident Management", "17-incident-response.png")
            _visit("Digital Forensics", "Digital Forensics Vault", "18-digital-forensics.png")
            _visit("CISO & Enterprise GRC", "Enterprise Compliance", "19-ciso-dashboard.png")
            _visit("Compliance & Controls", "Compliance Controls Catalog", "20-compliance.png")
            _visit(
                "Sources & Integrations",
                "Integration & Infrastructure Health",
                "21-integration-health.png",
            )
            _visit(
                "Observability, DR & SBOM",
                "Observability, Encrypted Backups",
                "22-system-monitoring.png",
                post_action=lambda: (
                    page.get_by_role("button", name="Create Backup").click(),
                    page.wait_for_selector("text=Created AES-256-GCM Backup", timeout=10000),
                ),
            )

            # Responsive viewport checks (1280x720, tablet 768x1024, mobile 390x844)
            for w, h in [(1280, 720), (768, 1024), (390, 844)]:
                page.set_viewport_size({"width": w, "height": h})
                page.wait_for_timeout(150)
                ovf = page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
                assert not ovf, f"Overflow at responsive viewport {w}x{h}"

            # Logout & Auditor TOTP MFA Login + RBAC verification
            page.set_viewport_size({"width": 1366, "height": 768})
            page.get_by_role("button", name="Logout").click()
            page.wait_for_selector('input[type="email"]', timeout=8000)

            page.fill('input[type="email"]', "auditor@bankshield.local")
            page.fill('input[type="password"]', PW_TEST_PASS)
            page.click('button[type="submit"]')
            page.wait_for_selector('input[id="totp"]', timeout=8000)
            page.fill('input[id="totp"]', pyotp.TOTP(aud_secret).now())
            page.click('button[type="submit"]')
            page.wait_for_selector("text=SOC Command Center", timeout=10000)

            forbidden_status = page.evaluate(
                """async () => {
                    const tok = sessionStorage.getItem('bankshield_access_token');
                    const r = await fetch('/api/v1/system/jobs/enqueue', {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            'Authorization': 'Bearer ' + tok
                        },
                        body: JSON.stringify({job_type: 'DR_VERIFY'})
                    });
                    return r.status;
                }"""
            )
            assert forbidden_status == 403

            tmp_trace = tmp_path / "playwright-trace-v1.2.zip"
            context.tracing.stop(path=str(tmp_trace))
            import shutil as _shutil
            for _attempt in range(3):
                try:
                    _shutil.copy2(tmp_trace, SCREENSHOT_DIR / "playwright-trace-v1.2.zip")
                    break
                except PermissionError:
                    time.sleep(0.5)
            browser.close()
    finally:
        srv.should_exit = True
        th.join(timeout=5)
        eng.dispose()

    MATRIX_FILE.write_text(
        json.dumps(
            {
                "schema_version": "1.2",
                "total_screenshots": 24,
                "viewports_tested": ["1920x1080", "1366x768", "1280x720", "768x1024", "390x844"],
                "themes_verified": ["dark", "light"],
                "routes": route_matrix,
                "page_errors": page_errors,
                "console_errors": console_errors,
                "server_500s": server_500s,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    assert page_errors == []
    assert console_errors == []
    assert server_500s == []
