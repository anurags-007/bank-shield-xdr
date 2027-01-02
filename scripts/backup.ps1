<#
.SYNOPSIS
    Create an encrypted local BANK-SHIELD XDR Profile A backup with SHA-256 verification
#>
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location "$Root\backend"
try {
    & "$Root\.venv\Scripts\python.exe" -c @"
from sqlalchemy import select
from app.core.database import SessionLocal
from app.models.iam import User
from app.enterprise.observability_dr_devsecops import create_encrypted_backup
with SessionLocal() as db:
    admin = (
        db.execute(select(User).where(User.is_bootstrap_admin.is_(True), User.is_active.is_(True))).scalar_one_or_none()
        or db.execute(select(User).where(User.is_active.is_(True)).limit(1)).scalar_one_or_none()
    )
    if admin is None:
        raise RuntimeError('No active administrator account found. Complete first-run LIVE bootstrap before running backup.')
    job, art = create_encrypted_backup(db, scope='DATABASE_AND_METADATA', actor_user_id=admin.id, actor_email=admin.email)
    db.commit()
    print('BACKUP_CREATED', job.backup_code, art.storage_key, art.ciphertext_sha256)
"@
    if ($LASTEXITCODE -ne 0) { exit 1 }
} finally {
    Pop-Location
}
