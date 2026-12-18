# AgentTrust

AgentTrust is a **prototype** FastAPI service for workload identity checks in agent systems.
It validates bearer JWTs for issuer/audience/expiry and returns authenticated subject identity.

> This repository demonstrates controls and trade-offs for a portfolio project.
> It does **not** claim production-grade security.

## What exists today

- FastAPI backend with `/healthz`, `/readyz`, and `/api/whoami`
- JWT verification via static public key or JWKS
- SQLAlchemy schema for agents, grants, requests, and audit events
- Static frontend concept (`frontend_static/index.html`)
- Unit tests for auth/config/health/database behavior

## Trust model (prototype)

- Trust anchor is an external identity provider (OIDC-style JWT issuer).
- Agent identity is mapped from token `sub`.
- Authorization policy and grant revocation are data-model scaffolding only in this prototype.

See:
- [`docs/architecture.md`](docs/architecture.md)
- [`docs/security-model.md`](docs/security-model.md)

## Local setup (reproducible path)

```bash
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
# Optional PostgreSQL driver:
# python -m pip install -e '.[dev,postgres]'
```

Copy `.env.example` to `.env` and configure identity settings.

If `DATABASE_URL` is PostgreSQL, use exactly `postgresql+psycopg://...` and install the optional
`postgres` extra. Other PostgreSQL URL dialect prefixes are rejected to prevent implicit
driver mismatch (for example `psycopg2` when only `psycopg` extra is installed).

## Run

```bash
. .venv/bin/activate
uvicorn app.main:app --reload
```

## Validate

```bash
. .venv/bin/activate
ruff check .
pytest -q
```

## CI

GitHub Actions runs lint + tests on pull requests and pushes to `main` to keep prototype controls reproducible.
