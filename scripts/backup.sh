#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
(cd "$ROOT_DIR/backend" && ../.venv/bin/python -c "from sqlalchemy import select; from app.core.database import SessionLocal; from app.models.iam import User; from app.enterprise.observability_dr_devsecops import create_encrypted_backup; db=SessionLocal(); u=db.execute(select(User).where(User.email=='soc.admin@bankshield.local')).scalar_one(); j,a=create_encrypted_backup(db, scope='DATABASE_AND_METADATA', actor_user_id=u.id, actor_email=u.email); db.commit(); print('BACKUP_CREATED', j.backup_code, a.storage_key, a.ciphertext_sha256)")
