## Summary
<!-- Describe the fix, improvement, or documentation update cleanly. -->

## Related Issue / Finding
- Ref:

## Checklist (Required Before Review)
- [ ] All banking data, customers, and telemetry remain strictly **synthetic** (zero real PII or banking infrastructure)
- [ ] No real secrets, tokens, keys, `.env`, or `.db` files staged
- [ ] Monetary values remain integer paise (`BigInteger`) with `reconcile_ledger` delta = `0`
- [ ] New endpoints enforce `require_permissions(...)`, strict Pydantic (`extra="forbid"`), and audit logging
- [ ] Automated checks executed:
  - [ ] `ruff check app tests`
  - [ ] `bandit -r app -q`
  - [ ] `pytest -q`
  - [ ] `npm test && npm run build` (frontend)
- [ ] Honest distinction maintained between `LIVE_LAB_VERIFIED`, `FIXTURE_VERIFIED`, and `BLOCKED`
