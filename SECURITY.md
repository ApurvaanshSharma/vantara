# Security

Vantara is a portfolio/research SIEM/SOAR platform. It is built with
production-style controls, but it is not a hardened product and has not had an
external security review.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
**Security → Report a vulnerability** form on this repository, not in a public
issue. Include the affected endpoint or file, steps to reproduce, and the impact
you observed.

## Threat model

- **Ingested log content is attacker-controlled.** Anything shipped to
  `/api/v1/ingest` may come from a compromised host. The frontend renders it
  through React (no `dangerouslySetInnerHTML`), and detections treat it as data.
- **Log shippers** authenticate with a shared `X-API-Key`, compared in constant
  time.
- **Analysts and admins** authenticate with JWTs (HS256, fixed algorithm list,
  separate access and refresh token types).
- **The dev stack runs on one trusted machine.** Datastores in
  `docker-compose.yml` have no authentication, so every published port is bound
  to `127.0.0.1`.

## Controls

| Area | Control |
|---|---|
| Passwords | bcrypt, 8–72 characters enforced at the API |
| Accounts | Self-registration off by default (`ALLOW_SELF_REGISTRATION=false`); admins create accounts; the first admin comes from `scripts/create_admin.py` |
| Roles | `admin` and `analyst`; model retraining (`POST /ml/train`) and `/auth/admin-check` are admin-only |
| Brute force | Failed logins limited per client IP + email (5 per 15 min) and per IP (50 per 15 min); registration limited per IP; unknown emails cost the same bcrypt work as wrong passwords |
| Secrets | Read from the environment, never committed; the backend refuses to start with the `.env.example` placeholders or secrets under 32 characters, without echoing the value |
| CORS | Explicit origin allow-list (`CORS_ORIGINS`), no wildcard |
| Containers | Non-root user in both images |
| CI | Read-only `GITHUB_TOKEN`; third-party actions pinned to commit SHAs |

## Known limitations and trade-offs

These are deliberate v1 decisions, listed so nobody mistakes them for oversights:

- **Tokens live in `localStorage`.** An XSS in the frontend could steal them.
  The planned v2 moves them to `httpOnly`, `SameSite` cookies.
- **Refresh tokens aren't rotated or revocable.** A stolen refresh token works
  until it expires (7 days by default). The planned v2 rotates refresh tokens
  on use and keeps a deny-list in Redis.
- **The rate limiter fails open.** If Redis is unavailable, logins aren't
  counted (a warning is logged) instead of locking every analyst out.
- **The rate limiter keys on `request.client.host`.** Behind a reverse proxy,
  run uvicorn with `--proxy-headers` and a trusted `--forwarded-allow-ips`, or
  every client shares the proxy's limit.
- **The dev compose stack is not a deployment.** It has no TLS, OpenSearch's
  security plugin is disabled, and Redis has no password. Don't expose it
  beyond `127.0.0.1`.
- **Only two roles.** Any analyst can run SOAR playbooks (including IP blocks)
  and threat-intel lookups.
