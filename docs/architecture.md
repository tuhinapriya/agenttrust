# Architecture (Prototype)

## Components

1. **API layer (`app/main.py`)**
   - Exposes health/readiness endpoints.
   - Exposes authenticated identity endpoint (`/api/whoami`).
2. **Identity validation (`app/auth.py`)**
   - Parses bearer tokens.
   - Verifies issuer/audience/expiry/signature.
   - Supports either static public key or JWKS.
3. **Configuration (`app/config.py`)**
   - Loads environment-based settings.
   - Enforces algorithm allow-list and environment-aware validation.
4. **Persistence (`app/db.py`, `app/models.py`)**
   - SQLAlchemy tables for agent/task/tool-grant/audit records.
   - Current endpoints do not yet persist policy decisions.
5. **UI concept (`frontend_static/index.html`)**
   - Static control room concept for request and audit visualization.

## Request flow

1. Client sends `Authorization: Bearer <JWT>`.
2. API dependency validates token claims and signature.
3. On success, `/api/whoami` returns `{ "agent_id": "<sub>" }`.
4. On failure, API returns 401 (invalid identity) or 503 (verification backend misconfigured/unavailable).

## Key trade-offs

- **Current strength:** strict JWT algorithm allow-list and required claims.
- **Current gap:** no online revocation checks (`jti`, introspection, or issuer session revocation).
- **Current strength:** settings validation blocks risky config combinations.
- **Current gap:** no signed policy bundle or immutable audit sink yet.

## Next production-oriented steps

- Enforce mTLS and network-level trust boundaries.
- Add policy engine integration (allow/deny + reason codes).
- Persist and sign audit events in append-only storage.
- Add key rotation windows and cache invalidation strategy for JWKS.
