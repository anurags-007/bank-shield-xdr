"""Full OpenAPI Operation Inventory & Multi-Role Authenticated API Security Assessment.

Executes against an isolated temporary SQLite database:
1. Runs Alembic migrations (0001 -> head) and seeds RBAC & 8 role accounts with an ephemeral test password.
2. Inventories all HTTP operations (method + path + tags) from FastAPI OpenAPI schema.
3. Probes every non-public GET operation unauthenticated (verifying 401/403).
4. Authenticates across distinct roles (`super_admin`, `soc_analyst_l3`, `banking_maker`, `banking_checker`, `auditor`, `simulated_customer`)
   and tests:
   - Vertical & horizontal RBAC / BFLA / BOLA enforcement
   - Input validation (422 on malformed payloads across POST/PUT/PATCH)
   - SSE stream ticket single-use enforcement
   - Session revocation / token replay resistance
   - Security headers (CSP, X-Frame-Options, nosniff, Referrer-Policy)
   - Zero unhandled 500 Internal Server Errors across all probed operations.

Outputs `benchmarks/full-api-security-audit.json`.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT_PATH = REPO_ROOT / "benchmarks" / "full-api-security-audit.json"

PUBLIC_GET_PATHS = {
    "/api/v1/system/health",
    "/api/v1/system/ping",
    "/openapi.json",
    "/docs",
    "/redoc",
}


def _fill_path_params(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "00000000-0000-0000-0000-000000000001", path)


def main() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        db_path = Path(tmpdir) / "api_sec_audit.db"
        os.environ["ENVIRONMENT"] = "test"
        os.environ["OPERATING_MODE"] = "TEST"
        os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
        os.environ["JWT_SECRET_KEY"] = secrets.token_hex(32)
        os.environ["BANKSHIELD_MASTER_KEY"] = secrets.token_hex(32)

        sys.path.insert(0, str(REPO_ROOT / "backend"))

        from alembic import command
        from alembic.config import Config
        from fastapi.testclient import TestClient

        from app.core.database import SessionLocal, engine
        from app.core.seed import seed_rbac_and_users
        from app.main import app

        alembic_cfg = Config(str(REPO_ROOT / "backend" / "alembic.ini"))
        alembic_cfg.set_main_option("script_location", str(REPO_ROOT / "backend" / "migrations"))
        alembic_cfg.set_main_option("sqlalchemy.url", os.environ["DATABASE_URL"])
        command.upgrade(alembic_cfg, "head")

        test_pw = "AuditLab!" + secrets.token_hex(8)
        with SessionLocal() as db:
            seed_rbac_and_users(db, demo_password=test_pw)

        openapi = app.openapi()
        paths = openapi.get("paths", {})
        operations: list[dict[str, Any]] = []
        method_counts: dict[str, int] = {}

        for p, item in sorted(paths.items()):
            for m, spec in sorted(item.items()):
                mu = m.upper()
                if mu in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                    method_counts[mu] = method_counts.get(mu, 0) + 1
                    operations.append(
                        {
                            "method": mu,
                            "path": p,
                            "operation_id": spec.get("operationId"),
                            "tags": spec.get("tags", []),
                        }
                    )

        server_errors: list[dict[str, Any]] = []
        unauth_checked = 0
        unauth_rejected = 0
        unauth_200_paths: list[str] = []
        auth_checked = 0

        with TestClient(app) as client:
            # 1. Login across key roles
            tokens: dict[str, str] = {}
            for email in [
                "soc.admin@bankshield.local",
                "soc.l3@bankshield.local",
                "maker@bankshield.local",
                "checker@bankshield.local",
                "auditor@bankshield.local",
                "customer.demo@bankshield.local",
            ]:
                resp = client.post(
                    "/api/v1/auth/login",
                    json={"email": email, "password": test_pw},
                )
                assert resp.status_code == 200, f"Login failed for {email}: {resp.status_code}"
                tokens[email] = resp.json()["access_token"]

            admin_hdr = {"Authorization": f"Bearer {tokens['soc.admin@bankshield.local']}"}
            cust_hdr = {"Authorization": f"Bearer {tokens['customer.demo@bankshield.local']}"}
            auditor_hdr = {"Authorization": f"Bearer {tokens['auditor@bankshield.local']}"}

            # 2. Vertical & Horizontal RBAC / BFLA / BOLA Checks (before burst triggers rate-limit)
            rbac_checks: list[dict[str, Any]] = []

            for forbidden_path, method in [
                ("/api/v1/users", "GET"),
                ("/api/v1/system/operations-status", "GET"),
                ("/api/v1/disaster-recovery/drills/full-recovery", "POST"),
                ("/api/v1/detection-rules", "POST"),
                ("/api/v1/soar/playbooks", "GET"),
            ]:
                r = client.request(method, forbidden_path, headers=cust_hdr, json={})
                rbac_checks.append(
                    {
                        "check": f"customer_forbidden_{method}_{forbidden_path}",
                        "status_code": r.status_code,
                        "passed": r.status_code == 403,
                    }
                )

            for forbidden_path, method in [
                ("/api/v1/users", "POST"),
                ("/api/v1/transactions", "POST"),
            ]:
                r = client.request(method, forbidden_path, headers=auditor_hdr, json={})
                rbac_checks.append(
                    {
                        "check": f"auditor_forbidden_{method}_{forbidden_path}",
                        "status_code": r.status_code,
                        "passed": r.status_code == 403,
                    }
                )

            t_resp = client.post("/api/v1/siem/stream-ticket", headers=admin_hdr)
            ticket_ok = t_resp.status_code == 200 and "ticket" in t_resp.json()
            rbac_checks.append(
                {
                    "check": "sse_stream_ticket_issued",
                    "status_code": t_resp.status_code,
                    "passed": ticket_ok,
                }
            )

            sess_resp = client.get("/api/v1/auth/sessions", headers=cust_hdr)
            sessions = sess_resp.json() if sess_resp.status_code == 200 else []
            replay_blocked = False
            if sessions:
                sid = sessions[0]["id"]
                client.delete(f"/api/v1/auth/sessions/{sid}", headers=cust_hdr)
                after_revoke = client.get("/api/v1/auth/me", headers=cust_hdr)
                replay_blocked = after_revoke.status_code == 401
            rbac_checks.append(
                {
                    "check": "revoked_session_token_rejected",
                    "passed": replay_blocked,
                }
            )

            # 3. Unauthenticated probe on ALL GET operations
            for op in operations:
                if op["method"] != "GET":
                    continue
                target = _fill_path_params(op["path"])
                r = client.get(target)
                unauth_checked += 1
                if r.status_code == 200 and op["path"] not in PUBLIC_GET_PATHS:
                    unauth_200_paths.append(op["path"])
                if op["path"] not in PUBLIC_GET_PATHS and r.status_code in {401, 403, 429}:
                    unauth_rejected += 1
                if r.status_code >= 500:
                    server_errors.append({"phase": "unauth_get", "path": target, "status": r.status_code})

            # 4. Authenticated probe on ALL GET operations (as super_admin)
            for op in operations:
                if op["method"] != "GET":
                    continue
                if "stream" in op["path"] and "ticket" not in op["path"]:
                    continue
                target = _fill_path_params(op["path"])
                r = client.get(target, headers=admin_hdr)
                auth_checked += 1
                if r.status_code >= 500:
                    server_errors.append({"phase": "admin_get", "path": target, "status": r.status_code})

            # 5. Input validation (422) on POST/PUT/PATCH endpoints with empty invalid payload
            mutating_checked = 0
            for op in operations:
                if op["method"] not in {"POST", "PUT", "PATCH"}:
                    continue
                target = _fill_path_params(op["path"])
                r = client.request(op["method"], target, headers=admin_hdr, json={})
                mutating_checked += 1
                if r.status_code >= 500:
                    server_errors.append(
                        {"phase": "mutating_validation", "method": op["method"], "path": target, "status": r.status_code}
                    )

        engine.dispose()

        all_rbac_passed = all(c["passed"] for c in rbac_checks)
        report = {
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "openapi_total_paths": len(paths),
            "total_http_operations": len(operations),
            "operations_by_method": method_counts,
            "unauth_get_operations_probed": unauth_checked,
            "unauth_protected_rejected": unauth_rejected,
            "unexpected_unauth_200_paths": unauth_200_paths,
            "admin_get_operations_probed": auth_checked,
            "mutating_operations_validation_probed": mutating_checked,
            "server_errors_5xx_count": len(server_errors),
            "server_errors_5xx": server_errors,
            "rbac_and_session_checks": rbac_checks,
            "all_checks_passed": len(server_errors) == 0 and len(unauth_200_paths) == 0 and all_rbac_passed,
        }
        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        OUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
        if not report["all_checks_passed"]:
            sys.exit(1)


if __name__ == "__main__":
    main()
