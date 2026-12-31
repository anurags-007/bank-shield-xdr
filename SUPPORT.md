# Support — BANK-SHIELD XDR

## Scope of Support
BANK-SHIELD XDR (`v2.0.0-live-lab-rc.1`) is an open-source cybersecurity laboratory and research platform maintained on a best-effort community basis under the Apache License 2.0.

- **Laboratory Operations Only:** Do not use this project in live production banking infrastructure or against unauthorized third-party systems.
- **Supported Host Setup (Profile A):** Windows 11/10 (16 GB RAM) or Linux with Python 3.12+, Node.js 20+, Rust stable toolchain (optional pre-built wheel or MSVC Build Tools on Windows), and Go 1.24+.

## Where to Get Help
1. **Documentation & Architecture:** Browse `docs/` or build the static docs site locally (`mkdocs serve`) starting with [Installation Guide](docs/28-installation-guide.md), [Deployment Profiles](docs/03-deployment-profiles.md), and [Known Limitations](docs/39-known-limitations.md).
2. **Bug Reports & Feature Requests:** Open a GitHub Issue using the structured templates under `.github/ISSUE_TEMPLATE/`. Include exact OS, Python/Rust/Go/Node versions, `OPERATING_MODE`, and sanitized logs.
3. **Security Vulnerabilities:** **Never** report security issues in public Issues or Discussions. Follow [SECURITY.md](SECURITY.md) and GitHub Private Vulnerability Reporting (`/security/advisories/new`).
