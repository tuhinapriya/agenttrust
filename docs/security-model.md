# Security Model and Explicit Limits

## Prototype controls implemented

- JWT signature verification with asymmetric algorithms only (`RS*`, `ES*`).
- Required claims: `exp`, `iss`, `aud`, `sub`.
- Subject sanity check (non-empty string).
- Environment validation:
  - production/staging must configure JWT verification source.
  - cannot set both `JWT_PUBLIC_KEY` and `JWT_JWKS_URL`.
  - JWKS HTTPS enforcement is enabled by default.
- Distinct failure modes:
  - `401` for invalid/missing identity token.
  - `503` for unavailable/misconfigured verification backend.

## What this repository does **not** guarantee

- No full authorization policy engine in request path yet.
- No formal proof of workload attestation.
- No hardware-rooted identity, TPM binding, or confidential-compute attestation.
- No prevention of token replay beyond JWT expiry.
- No guaranteed revocation propagation latency.

## Threats partially addressed

- Token tampering and claim omission.
- Incorrect audience/issuer acceptance.
- Misconfiguration that silently disables verification.

## Threats not fully addressed yet

- Compromised but valid upstream issuer.
- Insider misuse of admin grants.
- Exfiltration from downstream systems after identity acceptance.
- End-to-end supply-chain compromise.

Use this prototype as an educational foundation, not as a drop-in production security boundary.
