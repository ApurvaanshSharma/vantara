# Vantara

**AI-native Security Operations Center platform** — an open-source SIEM/SOAR system built to demonstrate SOC engineering, detection engineering, and applied ML for threat detection.

> 🚧 Phase 9 (testing, CI/CD hardening) complete and verified on GitHub Actions; documentation in progress. See [`docs/architecture`](docs/architecture) for the system design.

## Status

- [x] Phase 1 — Repo scaffolding & infrastructure skeleton
- [x] Phase 2 — Backend foundation (FastAPI, Postgres, JWT auth)
- [x] Phase 3 — Ingestion & normalization pipeline (Redis Streams, Celery, OpenSearch)
- [x] Phase 4 — Detection engine (Sigma, YARA, MITRE ATT&CK mapping)
- [x] Phase 5 — Threat intelligence enrichment (AbuseIPDB, AlienVault OTX)
- [x] Phase 6 — ML-based anomaly detection (Isolation Forest, Random Forest, SHAP)
- [x] Phase 7 — Frontend dashboards (Next.js)
- [x] Phase 8 — Case management & SOAR playbooks
- [ ] Phase 9 — Testing, CI/CD hardening, documentation

## Stack

FastAPI · Next.js · PostgreSQL · Redis · OpenSearch · Sigma · YARA · scikit-learn · Docker Compose

## Local development

```bash
cp .env.example .env
# Replace the two "changeme" placeholders in .env with real secrets — the
# backend refuses to start without them:
#   JWT_SECRET_KEY=$(openssl rand -hex 32)
#   INGEST_API_KEY=$(openssl rand -hex 32)
docker compose up -d
docker compose ps        # confirm postgres, redis, opensearch, opensearch-dashboards are all "healthy"

# Create the first (admin) account — prompts for a password
docker compose exec backend alembic upgrade head
docker compose exec backend python -m scripts.create_admin you@example.com
```

Self-registration is off by default. Admins create analyst accounts with
`POST /api/v1/auth/register` using their own bearer token. Set
`ALLOW_SELF_REGISTRATION=true` in `.env` only on a machine nothing else can reach.

All published ports are bound to `127.0.0.1`, so the datastores (Redis has no
password and OpenSearch runs with its security plugin disabled in dev) aren't
reachable from your network.

OpenSearch Dashboards: http://localhost:5601
Vantara dashboard: http://localhost:3000

**Linux/WSL only — do this before first run**, or the `opensearch` container will crash-loop:

```bash
sudo sysctl -w vm.max_map_count=262144
```

To make it permanent, add `vm.max_map_count=262144` to `/etc/sysctl.conf`.

## Security

See [SECURITY.md](SECURITY.md) for the threat model, the security controls in
place, known trade-offs, and how to report a vulnerability.

## Architecture

See [`docs/architecture`](docs/architecture) for the system diagram and the scope/design-decision rationale (what was cut from the original spec, and why).

## License

MIT — see [LICENSE](LICENSE).
