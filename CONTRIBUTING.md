# Contributing to BANK-SHIELD XDR

1. Follow the modular domain boundaries under `backend/app/` and `frontend/src/`.
2. Never use floating-point numbers for financial balances or ledger entries.
3. Keep all timestamps in UTC internally (`Asia/Kolkata` for default display).
4. Ensure every new API endpoint enforces RBAC permissions, strict Pydantic validation (`extra="forbid"`), and audit logging.
5. Run automated tests, linters, and security scans (`pytest`, `ruff`, `bandit`, `npm test`) before submitting changes.
6. Only use synthetic data and benign test fixtures.
