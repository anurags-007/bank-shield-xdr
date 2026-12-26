"""CLI runner for reproducible synthetic banking dataset generation."""

import argparse
import json
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.banking.synthetic_generator import PROFILES, generate_synthetic_dataset  # noqa: E402
from app.core.database import SessionLocal  # noqa: E402
from app.core.seed import seed_rbac_and_users  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="BANK-SHIELD XDR Synthetic Data Generator")
    parser.add_argument("--profile", choices=list(PROFILES.keys()), default="small")
    parser.add_argument("--seed", type=int, default=20261225)
    args = parser.parse_args()

    with SessionLocal() as db:
        seed_rbac_and_users(db)
        result = generate_synthetic_dataset(db, profile_name=args.profile, seed=args.seed)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
