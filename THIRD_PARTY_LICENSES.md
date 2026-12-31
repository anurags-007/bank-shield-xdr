# BANK-SHIELD XDR — Third-Party Open-Source License Inventory

All dependencies are selected to ensure compatibility with free, open-source, offline-capable local deployment. No paid APIs or proprietary AI services are required.

> [!NOTE]
> License strings below reflect standard upstream OSI/FSF classifications for the selected packages and services. Before distributing binaries or container images, automated SBOM generation (`syft`) and license auditing will verify exact installed versions.

## 1. Backend & Core Python Dependencies

| Component | Purpose | License | Notes |
|---|---|---|---|
| Python 3.12 | Runtime | PSF License 2.0 | Permissive |
| FastAPI | REST & WebSocket API framework | MIT | Permissive |
| google-re2 (`1.1.20261208`) | Linear-time DFA/NFA SIEM regular expression fallback (ReDoS prevention) | BSD-3-Clause | Permissive (pinned in `backend/requirements.txt`) |
| Pydantic / pydantic-settings | Schema validation & config | MIT | Permissive |
| SQLAlchemy 2.0 | ORM & SQL Core | MIT | Permissive |
| Alembic | Database schema migrations | MIT | Permissive |
| Uvicorn | ASGI server | BSD-3-Clause | Permissive |
| PyJWT | JWT encoding/decoding | MIT | Permissive |
| argon2-cffi | Argon2id password hashing | MIT | Permissive |
| pyotp | TOTP MFA generation & verification | MIT | Permissive |
| cryptography (`51.0.1`) | AES-256-GCM vault/backup encryption & Ed25519/HMAC-SHA256 checkpoints | Apache-2.0 / BSD-3-Clause | Dual permissive (pinned) |
| python-multipart | Form/file parsing | Apache-2.0 | Permissive |
| httpx | Async HTTP client & FastAPI test client | BSD-3-Clause | Permissive |
| structlog | Structured JSON logging | MIT / Apache-2.0 | Dual permissive |
| prometheus-client | Metrics exposition | Apache-2.0 | Permissive |
| opentelemetry-api / sdk | Distributed tracing | Apache-2.0 | Permissive |
| Celery | Distributed task queue (Profile B/C) | BSD-3-Clause | Permissive |
| pytest / pytest-asyncio | Automated testing | MIT / Apache-2.0 | Permissive |
| ruff / bandit | Linting & Python SAST | MIT / Apache-2.0 | Permissive |

## 2. AI/ML & Data Simulation Dependencies

| Component | Purpose | License | Notes |
|---|---|---|---|
| NumPy | Numerical computing | BSD-3-Clause | Permissive |
| Pandas | Tabular feature processing | BSD-3-Clause | Permissive |
| SciPy | Statistical utilities | BSD-3-Clause | Permissive |
| Scikit-learn (`1.6.1`) | Baseline & anomaly ML models | BSD-3-Clause | Permissive (pinned in `backend/requirements.txt`) |
| XGBoost (`2.1.3`) | Gradient-boosted fraud classifier | Apache-2.0 | Permissive (pinned) |
| SHAP (`0.46.0`) | Explainable AI attributions | MIT | Permissive (pinned) |
| Joblib (`1.4.2`) | SHA-256 verified local artifact serialization | BSD-3-Clause | Permissive (pinned) |
| Matplotlib (`3.10.0`) *(Removed in Phase 7)* | Removed optional plotting dependency to eliminate transitive `Pillow` CVE-2026-137940 (`shap` runs with `have_matplotlib=False`) | PSF-based / Matplotlib | Removed from `backend/requirements.txt` |
| NetworkX (`3.4.2`) | Lightweight graph analytics & community detection (Profile A) | BSD-3-Clause | Permissive (pinned) |
| Neo4j Python Driver (`5.27.0`) | Optional Profile B Neo4j Community Edition connectivity | Apache-2.0 | Permissive (pinned) |
| MLflow (`mlflow-skinny==2.19.0`) | Local model lifecycle & experiment tracking | Apache-2.0 | Permissive (pinned) |
| Faker (`33.1.0`) | Synthetic banking & identity data | MIT | Permissive (pinned) |

## 3. Frontend Dependencies

| Component | Purpose | License | Notes |
|---|---|---|---|
| React 18 | UI library | MIT | Permissive |
| TypeScript | Static typing | Apache-2.0 | Permissive |
| Vite | Frontend build tool | MIT | Permissive |
| Tailwind CSS | Utility-first styling | MIT | Permissive |
| Lucide React | Iconography | ISC | Permissive |
| TanStack Query | Server state & caching | MIT | Permissive |
| Apache ECharts (`echarts`) | SOC telemetry & fraud charts | Apache-2.0 | Permissive |
| Cytoscape.js (`3.30.4`) | Interactive mule network graph | MIT | Permissive (pinned) |
| Vitest / Testing Library | Frontend unit/component tests | MIT | Permissive |
| Playwright | End-to-end browser testing | Apache-2.0 | Permissive |

## 4. Infrastructure, Databases & Security Tools (Profiles A/B/C)

| Component | Profile | Purpose | License | License Consideration |
|---|---|---|---|---|
| PostgreSQL 16 | A, B, C | Primary transactional DB | PostgreSQL License | Permissive |
| Valkey 8 | A, B, C | Cache & task broker (OSS Redis fork) | BSD-3-Clause | Permissive (chosen over Redis RSALv2/SSPLv1) |
| Nginx | A, B, C | Reverse proxy & TLS termination | BSD-2-Clause | Permissive |
| Prometheus & Grafana | B, C | Metrics & dashboards | Apache-2.0 / AGPL-3.0 | Grafana AGPL-3.0 applies to server distribution |
| OpenSearch | B, C | SIEM event indexing & search | Apache-2.0 | Permissive |
| Neo4j Community Edition | B, C | Graph database | GPL-3.0 | Copyleft; interacted with over Bolt protocol / separated service |
| Wazuh | B, C | Host EDR & SIEM agent | GPL-2.0 | Copyleft; runs as isolated container/agent |
| Suricata & Zeek | B, C | IDS & network metadata | GPL-2.0 / BSD-3-Clause | Isolated network sensor containers |
| Keycloak | B, C | Enterprise OIDC / IdP | Apache-2.0 | Permissive |
| Apache Kafka | C | High-throughput event streaming | Apache-2.0 | Permissive |
| Shuffle Community Edition / Custom Python | B, C / A | SOAR orchestration | AGPL-3.0 / Project License | Profile A uses native MIT/Apache-compatible Python engine |
| MISP | B, C | Threat intelligence platform | AGPL-3.0 | Isolated external TI container |
| Semgrep CE / Gitleaks / Syft / Grype / OWASP ZAP / Trivy | DevSecOps | SAST, secrets, SBOM, DAST, container scan | LGPL-2.1 / MIT / Apache-2.0 | Dev/CI security tooling |

## 5. Project License

BANK-SHIELD XDR source code is licensed under the **Apache License 2.0** (see `LICENSE`).
