# AgentTrust

AgentTrust is a **prototype FastAPI workload-identity service** for agent systems. It verifies asymmetric bearer JWTs, validates required issuer, audience, expiry, and subject claims, and returns the authenticated workload identity from `sub`.

```mermaid
flowchart LR
    C[Client workload] -->|Bearer JWT| A[AgentTrust API]
    A -->|kid lookup when configured| J[(Issuer JWKS)]
    J -->|public signing key| A
    A -->|validate signature and claims| V{Identity valid?}
    V -->|yes| W["200: agent_id = sub"]
    V -->|invalid or missing token| U[401]
    V -->|verification backend unavailable or misconfigured| S[503]
```

**Evidence at a glance:** 30 automated tests cover authentication, configuration, health, and database behavior. The implemented API distinguishes `401` for invalid or missing identity from `503` for an unavailable or misconfigured verification backend. Grant and audit tables exist, but prototype grants are not yet enforced in the request path.

## What exists today

- FastAPI backend with `/healthz`, `/readyz`, and `/api/whoami`
- JWT signature verification via a static public key or HTTPS JWKS endpoint
- Required `exp`, `iss`, `aud`, and `sub` claims with an `RS*`/`ES*` algorithm allow-list
- SQLAlchemy schema for agents, grants, requests, and audit events
- A static UI concept in `frontend_static/index.html`; it is not wired to a live policy or audit backend

The static control-room UI illustrates request, grant, and audit concepts. The values shown there are presentation fixtures, not proof that authorization or revocation is active.

## Trust model (prototype)

- Trust anchor is an external identity provider (OIDC-style JWT issuer).
- Workload identity is mapped from the verified token `sub`.
- Authorization policy, grant checks, grant revocation, and persistence of policy decisions are model scaffolding only.
- A valid JWT establishes identity; it does not demonstrate full workload attestation or authorization.

See:
- [`docs/architecture.md`](docs/architecture.md)
- [`docs/security-model.md`](docs/security-model.md)

## Quick setup

```bash
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
cp .env.example .env
# Configure one JWT verification source, then:
uvicorn app.main:app --reload
```

For PostgreSQL, install the `postgres` extra and use the `postgresql+psycopg://...` dialect; other PostgreSQL prefixes are rejected to avoid driver mismatch.

## Validate

```bash
ruff check .
pytest -q
```

The default validation path currently reports all 30 tests passing. GitHub Actions runs lint and the same test suite on pull requests and pushes to `main`.

## Explicit limitations

- `401`: missing, malformed, expired, incorrectly signed, or claim-invalid identity token.
- `503`: signing key/JWKS failure, insecure JWKS behavior, or unavailable verification configuration.
- Prototype grant records do not yet authorize `/api/whoami` or any tool request.
- No online revocation checks, hardware-rooted identity, anti-replay guarantee beyond expiry, signed policy bundle, or immutable audit sink is provided.

## CI

GitHub Actions makes the prototype's lint and test controls reproducible, but CI does not turn the prototype into a production security boundary.
