# Contributing to BANK-SHIELD XDR

Thank you for contributing to **BANK-SHIELD XDR** (*Detect. Correlate. Investigate. Protect.*).

## 1. Local Contributor Setup

```bash
git clone https://github.com/anurags-007/bank-shield-xdr.git
cd bank-shield-xdr
# Windows PowerShell:
.\scripts\setup.ps1
# Linux / macOS:
./scripts/setup.sh
```

Never commit `.env`, SQLite `.db` files, MLflow local run directories, private signing keys, or host-specific paths.

## 2. Engineering & Security Standards

1. **Modular Boundaries:** Keep domain logic under `backend/app/<domain>/` and UI modules under `frontend/src/features/` and `frontend/src/components/soc/`.
2. **Financial Integrity:** Always use exact integer paise (`BigInteger`) for monetary amounts and never bypass Maker-Checker dual control (`CREATED -> PENDING_APPROVAL -> APPROVED -> RISK_REVIEW -> EXECUTED`).
3. **Timestamps:** Persist and evaluate timestamps in UTC (`Asia/Kolkata` for default display formatting).
4. **Access Control:** Every endpoint must enforce `require_permissions(...)`, object-level ownership checks (`simulated_customer`), strict Pydantic validation (`StrictSchema`), and hash-chained `AuditLog` entries.
5. **Safe Rule & Search Grammar:** Never introduce `eval()`, dynamic SQL string interpolation, or unvalidated remote URL fetches (use `_PinnedPublicSyncBackend` SSRF controls).
6. **Synthetic Data Only:** All test cases, detection examples, and datasets must use synthetic customer identities and benign laboratory telemetry.

## 3. Required Verification Commands

Before opening a pull request:

```powershell
cd backend
..\.venv\Scripts\ruff.exe check app tests
..\.venv\Scripts\bandit.exe -r app -q
..\.venv\Scripts\pytest.exe -q
cd ..\frontend
npm test
npm run build
```

## 4. Responsible Security Disclosure

**Do not report security vulnerabilities in public GitHub Issues.** Follow [SECURITY.md](SECURITY.md) for private disclosure and coordinated remediation.
