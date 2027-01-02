"""Safe migration utility: preserve and upgrade legacy v1.x/v2.0 SQLite DB to LIVE namespace.

- Never deletes or overwrites the existing legacy database.
- Creates a timestamped backup under backups/pre-live-migration/.
- Copies the SQLite DB to backend/data/live/bankshield_live.db (unless target exists).
- Applies Alembic migrations up to head (0018).
- Identifies legacy synthetic/seeded accounts and optionally marks them for mandatory
  password rotation while revoking active sessions, preserving all operational/ledger data.

Usage:
    python scripts/migrate_legacy_db_to_live.py [--flag-seeded-rotation] [--force-target]
"""

from __future__ import annotations

import argparse
import os
import shutil
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))


def _sqlite_backup(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(src)) as s_conn, sqlite3.connect(str(dst)) as d_conn:
        s_conn.backup(d_conn)


def main() -> int:
    parser = argparse.ArgumentParser(description="Safely migrate legacy BANK-SHIELD DB to LIVE namespace.")
    parser.add_argument(
        "--source",
        default=str(BACKEND / "data" / "bankshield_xdr.db"),
        help="Path to legacy SQLite DB (default: backend/data/bankshield_xdr.db)",
    )
    parser.add_argument(
        "--target",
        default=str(BACKEND / "data" / "live" / "bankshield_live.db"),
        help="Destination LIVE SQLite DB (default: backend/data/live/bankshield_live.db)",
    )
    parser.add_argument(
        "--flag-seeded-rotation",
        action="store_true",
        help="Mark seeded synthetic accounts must_rotate_password=True and revoke their sessions.",
    )
    parser.add_argument(
        "--force-target",
        action="store_true",
        help="Allow overwriting destination target ONLY after creating a pre-migration backup of target.",
    )
    args = parser.parse_args()

    src = Path(args.source).resolve()
    dst = Path(args.target).resolve()
    if not src.exists():
        print(f"[migrate] Legacy DB not found at {src}. Nothing to migrate.")
        return 0

    stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    bak_dir = ROOT / "backups" / "pre-live-migration"
    bak_dir.mkdir(parents=True, exist_ok=True)
    src_bak = bak_dir / f"{src.stem}_{stamp}.db.bak"
    _sqlite_backup(src, src_bak)
    print(f"[migrate] Created pre-migration backup of source DB: {src_bak.relative_to(ROOT)}")

    if dst.exists():
        if not args.force_target:
            print(
                f"[migrate] Target LIVE DB already exists at {dst.relative_to(ROOT)}. "
                "Preserving existing LIVE database. Pass --force-target to replace after backup."
            )
            return 1
        dst_bak = bak_dir / f"{dst.stem}_existing_{stamp}.db.bak"
        _sqlite_backup(dst, dst_bak)
        print(f"[migrate] Backed up existing target DB to {dst_bak.relative_to(ROOT)}")
        for ext in ("", "-wal", "-shm"):
            p = Path(str(dst) + ext)
            if p.exists():
                p.unlink()

    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_bak, dst)

    env = os.environ.copy()
    env["OPERATING_MODE"] = "LIVE"
    env["SIMULATION_MODE"] = "false"
    env["DATABASE_URL"] = f"sqlite:///{dst.as_posix()}"

    res = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=str(BACKEND),
        env=env,
        check=False,
    )
    if res.returncode != 0:
        print("[migrate] Alembic upgrade failed; original DB remains untouched and backed up.")
        return res.returncode

    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import sessionmaker

    from app.core.seed import ensure_live_catalog
    from app.core.utils import utc_now
    from app.models.iam import RefreshTokenSession, SystemBootstrapState, User

    engine = create_engine(f"sqlite:///{dst.as_posix()}", future=True)
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    try:
        with Session() as db:
            ensure_live_catalog(db, include_sim_fixtures=False)
            seeded_users = db.execute(select(User).where(User.is_synthetic.is_(True))).scalars().all()
            boot = db.execute(select(SystemBootstrapState)).scalar_one_or_none()
            active_real_users = db.execute(select(User).where(User.is_active.is_(True))).scalars().all()
            if boot is not None and len(active_real_users) > 0 and not boot.setup_completed:
                boot.setup_completed = True
                boot.setup_token_hash = None
                boot.completed_at = utc_now()

            flagged = 0
            revoked = 0
            if args.flag_seeded_rotation:
                now = utc_now()
                for u in seeded_users:
                    u.must_rotate_password = True
                    flagged += 1
                    sessions = (
                        db.execute(
                            select(RefreshTokenSession).where(
                                RefreshTokenSession.user_id == u.id,
                                RefreshTokenSession.is_revoked.is_(False),
                            )
                        )
                        .scalars()
                        .all()
                    )
                    for s in sessions:
                        s.is_revoked = True
                        s.revoked_at = now
                        s.revoked_reason = "LEGACY_SEEDED_MIGRATION_ROTATION_REQUIRED"
                        revoked += 1
            db.commit()
            print(
                f"[migrate] Migration complete -> target={dst.relative_to(ROOT)}, "
                f"seeded_accounts_detected={len(seeded_users)}, "
                f"flagged_for_rotation={flagged}, sessions_revoked={revoked}"
            )
    finally:
        engine.dispose()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
