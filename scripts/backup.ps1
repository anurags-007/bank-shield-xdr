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
    admin = db.execute(select(User).where(User.email == 'soc.admin@bankshield.local')).scalar_one()
    job, art = create_encrypted_backup(db, scope='DATABASE_AND_METADATA', actor_user_id=admin.id, actor_email=admin.email)
    db.commit()
    print('BACKUP_CREATED', job.backup_code, art.storage_key, art.ciphertext_sha256)
"@
    if ($LASTEXITCODE -ne 0) { exit 1 }
} finally {
    Pop-Location
}
