"""Non-destructive SQLite-to-PostgreSQL data migration utility for BANK-SHIELD XDR Profile B.

Copies schema & rows in foreign-key dependency order using SQLAlchemy metadata.
Does NOT alter or delete the source SQLite database.
"""

import argparse
import sys
from pathlib import Path

from sqlalchemy import create_engine, text

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import app.models  # noqa: E402, F401
from app.core.database import Base  # noqa: E402


def migrate_sqlite_to_postgres(sqlite_path: Path, pg_url: str, *, batch_size: int = 500) -> dict:
    if not sqlite_path.exists():
        raise FileNotFoundError(f"Source SQLite DB not found: {sqlite_path}")
    if not pg_url.startswith("postgresql"):
        raise ValueError("Target URL must start with postgresql:// or postgresql+psycopg://")

    src_eng = create_engine(f"sqlite:///{sqlite_path.resolve()}", future=True)
    dst_eng = create_engine(pg_url, future=True)

    # Create target schema from canonical metadata (or alembic upgrade head beforehand)
    Base.metadata.create_all(bind=dst_eng)
    copied: dict[str, int] = {}

    with src_eng.connect() as src_conn, dst_eng.begin() as dst_conn:
        for table in Base.metadata.sorted_tables:
            rows = src_conn.execute(table.select()).mappings().all()
            if not rows:
                copied[table.name] = 0
                continue
            dst_conn.execute(text(f'DELETE FROM "{table.name}"'))  # noqa: S608
            for i in range(0, len(rows), batch_size):
                chunk = [dict(r) for r in rows[i : i + batch_size]]
                dst_conn.execute(table.insert(), chunk)
            copied[table.name] = len(rows)

    src_eng.dispose()
    dst_eng.dispose()
    return copied


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate BANK-SHIELD XDR SQLite DB to PostgreSQL.")
    parser.add_argument(
        "--sqlite",
        type=Path,
        default=BACKEND_DIR / "data" / "bankshield_xdr.db",
        help="Path to source SQLite database",
    )
    parser.add_argument("--postgres-url", required=True, help="Target SQLAlchemy PostgreSQL URL")
    args = parser.parse_args()

    summary = migrate_sqlite_to_postgres(args.sqlite, args.postgres_url)
    total_rows = sum(summary.values())
    print(f"Migrated {len(summary)} tables ({total_rows} total rows) to PostgreSQL.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
