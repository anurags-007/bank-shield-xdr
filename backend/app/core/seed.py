"""Idempotent database seeder for 12 RBAC roles, permissions, and synthetic lab users."""

import os
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.rbac import PERMISSIONS, ROLE_DEFINITIONS
from app.core.security import hash_password, utc_now
from app.core.tenant import ensure_default_organization
from app.correlation.correlation_engine import ensure_default_correlation_rules
from app.correlation.unified_risk_engine import ensure_default_unified_risk_policy
from app.enterprise.compliance_grc import ensure_compliance_catalog
from app.enterprise.observability_dr_devsecops import ensure_bcp_slos_and_plans
from app.enterprise.phase10_assurance import (
    ensure_integration_registry,
    ensure_security_findings_register,
)
from app.enterprise.zero_trust_crypto_privacy import (
    _ensure_ed25519_signing_key,
    ensure_default_keys_and_secrets,
    ensure_privacy_assets_and_baselines,
)
from app.forensics.vault_engine import ensure_default_retention_policies
from app.fraud.model_lifecycle import ensure_feature_schema_version
from app.fraud.risk_engine import ensure_default_fraud_policy_and_rules
from app.graph.analytics import ensure_default_graph_rules_and_policy
from app.graph.ingestion import ensure_graph_schema_version
from app.models.banking import BankAccount, Customer, CustomerProfile, LedgerAccount
from app.models.governance import SystemHealth
from app.models.iam import Permission, Role, RolePermission, SystemBootstrapState, User, UserRole
from app.security_analytics.entity_risk_and_rules import ensure_phase6_mitre_and_rules
from app.security_analytics.network_endpoint import ensure_default_vulnerabilities_and_endpoints
from app.security_analytics.threat_intel_feeds import ensure_default_ti_sources_and_indicators
from app.security_analytics.ueba_engine import ensure_default_peer_groups
from app.siem.adapters import ensure_default_integrations
from app.siem.rules_catalog import ensure_default_rules
from app.siem.threat_intel import ensure_default_indicators
from app.soar.incidents_engine import ensure_default_sla_policies
from app.soar.playbook_engine import ensure_default_soar_playbooks
from app.soar.response_policy import ensure_default_response_policy

SYNTHETIC_DEMO_USERS: list[tuple[str, str, str]] = [
    ("soc.admin@bankshield.local", "Aarav Sharma (Synthetic Admin)", "super_admin"),
    ("soc.manager@bankshield.local", "Priya Nair (Synthetic SOC Manager)", "soc_manager"),
    ("soc.l3@bankshield.local", "Vikram Rao (Synthetic L3 Analyst)", "soc_analyst_l3"),
    ("fraud.analyst@bankshield.local", "Meera Iyer (Synthetic Fraud Analyst)", "fraud_analyst"),
    ("maker@bankshield.local", "Rohan Verma (Synthetic Banking Maker)", "banking_maker"),
    ("checker@bankshield.local", "Ananya Gupta (Synthetic Banking Checker)", "banking_checker"),
    ("auditor@bankshield.local", "Karan Malhotra (Synthetic Auditor)", "auditor"),
    ("customer.demo@bankshield.local", "Neha Kulkarni (Synthetic Customer)", "simulated_customer"),
]


def ensure_live_catalog(
    db: Session, *, include_sim_fixtures: bool = False
) -> dict[str, str]:
    """Seed RBAC permissions/roles and non-synthetic detection/compliance catalogs only.

    Never creates demo accounts, shared passwords, or synthetic customers/endpoints in LIVE mode.
    """
    settings = get_settings()
    is_live = settings.operating_mode.upper() == "LIVE"
    if include_sim_fixtures and is_live and settings.app_env.lower() != "testing":
        raise PermissionError("Synthetic fixture seeding is forbidden in LIVE operating mode.")

    ensure_default_organization(db)

    # 1. Permissions
    perm_map: dict[str, Permission] = {}
    for code, (resource, action, desc) in PERMISSIONS.items():
        perm = db.execute(select(Permission).where(Permission.code == code)).scalar_one_or_none()
        if perm is None:
            perm = Permission(code=code, resource=resource, action=action, description=desc)
            db.add(perm)
            db.flush()
        perm_map[code] = perm

    # 2. Roles & RolePermissions
    role_map: dict[str, Role] = {}
    for role_name, (display_name, desc, perm_codes) in ROLE_DEFINITIONS.items():
        role = db.execute(select(Role).where(Role.name == role_name)).scalar_one_or_none()
        if role is None:
            role = Role(
                name=role_name,
                display_name=display_name,
                description=desc,
                is_system_role=True,
            )
            db.add(role)
            db.flush()
        role_map[role_name] = role

        existing_perm_ids = set(
            db.execute(
                select(RolePermission.permission_id).where(RolePermission.role_id == role.id)
            ).scalars()
        )
        for p_code in perm_codes:
            p_obj = perm_map[p_code]
            if p_obj.id not in existing_perm_ids:
                db.add(RolePermission(role_id=role.id, permission_id=p_obj.id))

    from sqlalchemy import column, table
    from sqlalchemy import inspect as sa_inspect

    insp = sa_inspect(db.connection())
    # 3. Ensure SystemBootstrapState record exists (when schema includes 0018+)
    if insp.has_table("system_bootstrap_state"):
        bs_row = db.execute(select(SystemBootstrapState)).scalar_one_or_none()
        if bs_row is None:
            users_tbl_chk = table("users", column("id"))
            user_exists = (
                db.execute(select(users_tbl_chk.c.id).limit(1)).scalar_one_or_none() is not None
            )
            db.add(
                SystemBootstrapState(
                    setup_completed=user_exists,
                    mode_namespace=settings.storage_namespace,
                )
            )
            db.flush()

    # 4. Operational SystemHealth & non-synthetic rules/compliance catalogs
    components = [
        ("fastapi_core", "HEALTHY", 2, '{"profile": "profile-a-lightweight"}'),
        ("database_engine", "HEALTHY", 4, '{"backend": "sqlalchemy"}'),
        ("audit_hash_chain", "HEALTHY", 1, '{"algorithm": "SHA-256"}'),
        ("banking_ledger_engine", "HEALTHY", 2, '{"precision": "integer_paise_double_entry"}'),
        ("siem_pipeline", "HEALTHY", 3, '{"rules_catalog": 100, "mode": "rust_re2"}'),
        ("fraud_ml_engine", "HEALTHY", 5, '{"phase": "phase-4", "xai": "shap", "shadow": true}'),
        (
            "graph_intel_engine",
            "HEALTHY",
            4,
            '{"phase": "phase-5", "profile_a": "networkx", "profile_b": "neo4j_ce_optional"}',
        ),
        (
            "security_analytics_engine",
            "HEALTHY",
            3,
            '{"phase": "phase-6", "modules": "ato,ueba,insider,api,network,endpoint,vuln,ti"}',
        ),
        (
            "unified_correlation_engine",
            "HEALTHY",
            4,
            '{"phase": "phase-7", "corr_rules": 28, "lineage": "enabled", "exposure": "paise"}',
        ),
        (
            "soar_forensics_engine",
            "HEALTHY",
            3,
            '{"phase": "phase-8", "playbooks": 15, "vault": "sha256"}',
        ),
        (
            "enterprise_grc_engine",
            "HEALTHY",
            3,
            '{"phase": "phase-9", "controls": 110, "frameworks": 16, "encryption": "aes-256-gcm"}',
        ),
    ]
    for comp, comp_status, latency_ms, details in components:
        row = db.execute(
            select(SystemHealth).where(SystemHealth.component == comp)
        ).scalar_one_or_none()
        if row is None:
            db.add(
                SystemHealth(
                    component=comp,
                    status=comp_status,
                    latency_ms=latency_ms,
                    details_json=details,
                    checked_at=utc_now(),
                )
            )
        else:
            row.status = comp_status
            row.latency_ms = latency_ms
            row.details_json = details

    ensure_default_rules(db)
    ensure_default_integrations(db)
    ensure_feature_schema_version(db)
    ensure_default_fraud_policy_and_rules(db)
    ensure_graph_schema_version(db)
    ensure_default_graph_rules_and_policy(db)
    ensure_default_peer_groups(db)
    ensure_phase6_mitre_and_rules(db)
    ensure_default_correlation_rules(db)
    ensure_default_unified_risk_policy(db)
    ensure_default_sla_policies(db)
    ensure_default_response_policy(db)
    ensure_default_soar_playbooks(db)
    ensure_default_retention_policies(db)
    ensure_compliance_catalog(db)
    ensure_default_keys_and_secrets(db)
    _ensure_ed25519_signing_key(db)
    ensure_privacy_assets_and_baselines(db)
    ensure_bcp_slos_and_plans(db)
    ensure_integration_registry(db)
    ensure_security_findings_register(db)

    if include_sim_fixtures:
        ensure_default_indicators(db)
        ensure_default_ti_sources_and_indicators(db)
        ensure_default_vulnerabilities_and_endpoints(db)

    db.commit()
    return {"roles_seeded": str(len(role_map)), "users_created": "0"}


def seed_rbac_and_users(
    db: Session, *, demo_password: str | None = None, allow_live_test: bool = False
) -> dict[str, str]:
    """Seed permissions, 12 roles, and synthetic demo users (SIMULATION / TEST only)."""
    settings = get_settings()
    if (
        settings.operating_mode.upper() == "LIVE"
        and settings.app_env.lower() != "testing"
        and not allow_live_test
    ):
        raise PermissionError(
            "Synthetic demo accounts are disabled in LIVE mode. "
            "Use the first-run bootstrap wizard or set OPERATING_MODE=SIMULATION."
        )

    ensure_live_catalog(db, include_sim_fixtures=True)
    role_map = {r.name: r for r in db.execute(select(Role)).scalars().all()}

    # Determine synthetic dev password without hardcoding secrets in source
    raw_pw = demo_password or os.getenv("SEED_DEFAULT_PASSWORD") or settings.seed_default_password
    generated_pw = False
    if not raw_pw or raw_pw.startswith("CHANGE_ME"):
        raw_pw = f"BankShield!{secrets.token_urlsafe(12)}"
        generated_pw = True

    from sqlalchemy import column, table
    from sqlalchemy import inspect as sa_inspect

    insp = sa_inspect(db.connection())
    user_col_names = {c["name"] for c in insp.get_columns("users")}
    has_v21_user_cols = "mfa_recovery_codes_hash_json" in user_col_names
    users_core = table(
        "users",
        column("id"),
        column("email"),
        column("full_name"),
        column("password_hash"),
        column("is_active"),
        column("is_locked"),
        column("failed_login_attempts"),
        column("mfa_enabled"),
        column("is_synthetic"),
        column("created_at"),
        column("updated_at"),
    )

    created_users: list[str] = []
    for email, full_name, role_name in SYNTHETIC_DEMO_USERS:
        existing_uid = db.execute(
            select(users_core.c.id).where(users_core.c.email == email)
        ).scalar_one_or_none()
        if existing_uid is None:
            import uuid

            new_uid = str(uuid.uuid4())
            if has_v21_user_cols:
                user = User(
                    id=new_uid,
                    email=email,
                    full_name=full_name,
                    password_hash=hash_password(raw_pw),
                    is_active=True,
                    is_synthetic=True,
                )
                db.add(user)
                db.flush()
            else:
                now_ts = utc_now()
                db.execute(
                    users_core.insert().values(
                        id=new_uid,
                        email=email,
                        full_name=full_name,
                        password_hash=hash_password(raw_pw),
                        is_active=True,
                        is_locked=False,
                        failed_login_attempts=0,
                        mfa_enabled=False,
                        is_synthetic=True,
                        created_at=now_ts,
                        updated_at=now_ts,
                    )
                )
            db.add(UserRole(user_id=new_uid, role_id=role_map[role_name].id, assigned_by="seed"))
            created_users.append(email)

    # Mark bootstrap completed only in explicit non-LIVE demo/test DBs
    if insp.has_table("system_bootstrap_state"):
        bs_row = db.execute(select(SystemBootstrapState)).scalar_one_or_none()
        if bs_row is not None and created_users:
            bs_row.setup_completed = True
            bs_row.initialized_at = utc_now()

    # 4. Synthetic Treasury & Demo Customer Account for Double-Entry Integrity
    treasury_cust = db.execute(
        select(Customer).where(Customer.customer_code == "SYN-SYS-TREASURY")
    ).scalar_one_or_none()
    if treasury_cust is None:
        treasury_cust = Customer(
            customer_code="SYN-SYS-TREASURY",
            full_name="BANK-SHIELD Synthetic Clearing & Treasury",
            email="treasury.internal@bankshield.local",
            phone_masked="+91-0000-000000",
            pan_masked="SIMSY0000T",
            kyc_status="VERIFIED",
            kyc_risk_tier="LOW",
            segment="CORPORATE",
            is_synthetic=True,
        )
        db.add(treasury_cust)
        db.flush()
        db.add(
            CustomerProfile(
                customer_id=treasury_cust.id,
                city="Mumbai",
                state="Maharashtra",
                occupation="Internal Clearing Treasury",
                monthly_income_paise=0,
                declared_source_of_funds="SYSTEM_CLEARING",
            )
        )
        treasury_acct = BankAccount(
            customer_id=treasury_cust.id,
            account_number="SIM000000000001",
            ifsc_code="SIMB0000001",
            account_type="INTERNAL_SYSTEM",
            status="ACTIVE",
            balance_paise=0,
            allow_overdraft=True,
            daily_limit_paise=100_000_000_000,
            single_txn_limit_paise=100_000_000_000,
            is_synthetic=True,
        )
        db.add(treasury_acct)
        db.flush()
        db.add(
            LedgerAccount(
                bank_account_id=treasury_acct.id,
                ledger_code="SYS-TREASURY-001",
                account_name="Synthetic System Clearing Treasury",
                normal_balance="ASSET",
                balance_paise=0,
            )
        )

    demo_uid = db.execute(
        select(users_core.c.id).where(users_core.c.email == "customer.demo@bankshield.local")
    ).scalar_one_or_none()
    if demo_uid is not None:
        demo_cust = db.execute(
            select(Customer).where(Customer.email == "customer.demo@bankshield.local")
        ).scalar_one_or_none()
        if demo_cust is None:
            demo_cust = Customer(
                user_id=demo_uid,
                customer_code="SYN-CUST-0001",
                full_name="Neha Kulkarni (Synthetic Customer)",
                email="customer.demo@bankshield.local",
                phone_masked="+91-98XX-XX0101",
                pan_masked="SIMPK1001A",
                kyc_status="VERIFIED",
                kyc_risk_tier="LOW",
                segment="RETAIL",
                is_synthetic=True,
            )
            db.add(demo_cust)
            db.flush()
            db.add(
                CustomerProfile(
                    customer_id=demo_cust.id,
                    city="Pune",
                    state="Maharashtra",
                    occupation="Software Engineer",
                    monthly_income_paise=15_000_000,
                    declared_source_of_funds="SALARY",
                )
            )
            demo_acct = BankAccount(
                customer_id=demo_cust.id,
                account_number="SIM990000000101",
                ifsc_code="SIMB0000001",
                account_type="SAVINGS",
                status="ACTIVE",
                balance_paise=0,
                allow_overdraft=False,
                daily_limit_paise=50_000_000,
                single_txn_limit_paise=25_000_000,
                is_synthetic=True,
            )
            db.add(demo_acct)
            db.flush()
            db.add(
                LedgerAccount(
                    bank_account_id=demo_acct.id,
                    ledger_code="LIAB-SIM990000000101",
                    account_name="Neha Kulkarni Savings Ledger",
                    normal_balance="CREDIT",
                    balance_paise=0,
                )
            )

    if created_users:
        record_audit_log(
            db,
            actor_user_id=None,
            actor_email="system-seeder",
            action="SYSTEM_SEED_INITIALIZED",
            resource_type="iam",
            resource_id="rbac_seed",
            outcome="SUCCESS",
            details={"created_synthetic_users": created_users, "roles_count": len(role_map)},
        )

    db.commit()
    return {
        "roles_seeded": str(len(role_map)),
        "users_created": str(len(created_users)),
        "ephemeral_credential_initialized": str(bool(generated_pw and created_users)),
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="BANK-SHIELD XDR catalog & simulation seeder")
    parser.add_argument(
        "--simulation",
        action="store_true",
        help="Explicitly seed synthetic demo accounts and lab fixtures (requires non-LIVE mode)",
    )
    args = parser.parse_args()
    settings = get_settings()
    with SessionLocal() as session:
        if args.simulation or settings.operating_mode.upper() == "SIMULATION":
            result = seed_rbac_and_users(session)
        else:
            result = ensure_live_catalog(session)
        print(
            f"Seed complete ({settings.operating_mode}): roles={result['roles_seeded']}, "
            f"users_created={result['users_created']}"
        )
