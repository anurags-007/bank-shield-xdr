# OWASP ZAP Baseline CI Policy

BANK-SHIELD XDR enforces **blocking** OWASP ZAP Baseline passive scanning in `.github/workflows/devsecops.yml` (`semgrep-and-zap-ci` job) without `|| true` and without `-I` warning suppression.

Any `FAIL` or unapproved `WARN` rule returns a non-zero exit code and blocks PR checks.

## Explicitly Approved Rule Exceptions (`.zap/rules.tsv`)

| ZAP Rule ID | Name | Policy | Technical Justification |
| :--- | :--- | :--- | :--- |
| `10035` | Strict-Transport-Security Header Not Set | `IGNORE` | In CI, Uvicorn runs behind `http://127.0.0.1:8000` without TLS termination (`enforce_https=false` in ephemeral test container). TLS and HSTS terminate at the Nginx reverse proxy (`infrastructure/nginx/nginx.conf`). |
| `10049` | Non-Storable Content | `IGNORE` | Banking and SOC endpoints intentionally enforce `Cache-Control: no-store` via `SecurityHeadersMiddleware` per OWASP ASVS to prevent sensitive API response caching in shared proxies/browsers. |
| `10096` | Timestamp Disclosure | `IGNORE` | Ephemeral health and telemetry responses intentionally emit ISO-8601 / Unix epoch UTC timestamps (`checked_at_utc`). No secret or internal path disclosure occurs. |

All security response headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`) and `--no-server-header` remain strictly enforced and validated by ZAP.
