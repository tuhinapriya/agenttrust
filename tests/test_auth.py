import io
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt import PyJWKClientError
from jwt.exceptions import PyJWKSetError

from app.auth import InsecureJwksRedirectError, _SafePyJWKClient
from app.main import create_app


def _build_rsa_keypair() -> tuple[bytes, bytes]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def _issue_token(monkeypatch, *, subject: str, issuer: str, audience: str, expired: bool = False) -> str:
    private_pem, public_pem = _build_rsa_keypair()
    monkeypatch.setenv("JWT_ISSUER", issuer)
    monkeypatch.setenv("JWT_AUDIENCE", audience)
    monkeypatch.setenv("JWT_PUBLIC_KEY", public_pem.decode())
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")

    payload = {
        "sub": subject,
        "iss": issuer,
        "aud": audience,
        "exp": int(time.time()) - 60 if expired else int(time.time()) + 300,
    }
    return jwt.encode(payload, private_pem, algorithm="RS256")


def test_valid_jwt_returns_agent_identity(monkeypatch) -> None:
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    private_pem, public_pem = _build_rsa_keypair()
    monkeypatch.setenv("JWT_PUBLIC_KEY", public_pem.decode())
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")

    token = jwt.encode(
        {
            "sub": "agent-123",
            "iss": "https://issuer.example.com",
            "aud": "agenttrust-api",
            "exp": int(time.time()) + 300,
        },
        private_pem,
        algorithm="RS256",
    )

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200
    assert response.json()["agent_id"] == "agent-123"


def test_missing_token_is_rejected(monkeypatch) -> None:
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    _private_pem, public_pem = _build_rsa_keypair()
    monkeypatch.setenv("JWT_PUBLIC_KEY", public_pem.decode())
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")

    client = TestClient(create_app())
    response = client.get("/api/whoami")

    assert response.status_code == 401


def test_wrong_issuer_is_rejected(monkeypatch) -> None:
    private_pem, public_pem = _build_rsa_keypair()
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    monkeypatch.setenv("JWT_PUBLIC_KEY", public_pem.decode())
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")

    token = jwt.encode(
        {
            "sub": "agent-123",
            "iss": "https://evil.example.com",
            "aud": "agenttrust-api",
            "exp": int(time.time()) + 300,
        },
        private_pem,
        algorithm="RS256",
    )

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


def test_wrong_audience_is_rejected(monkeypatch) -> None:
    private_pem, public_pem = _build_rsa_keypair()
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    monkeypatch.setenv("JWT_PUBLIC_KEY", public_pem.decode())
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")

    token = jwt.encode(
        {
            "sub": "agent-123",
            "iss": "https://issuer.example.com",
            "aud": "wrong-audience",
            "exp": int(time.time()) + 300,
        },
        private_pem,
        algorithm="RS256",
    )

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


def test_expired_token_is_rejected(monkeypatch) -> None:
    token = _issue_token(
        monkeypatch,
        subject="agent-123",
        issuer="https://issuer.example.com",
        audience="agenttrust-api",
        expired=True,
    )

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


def test_missing_subject_claim_is_rejected(monkeypatch) -> None:
    private_pem, public_pem = _build_rsa_keypair()
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    monkeypatch.setenv("JWT_PUBLIC_KEY", public_pem.decode())
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")

    token = jwt.encode(
        {
            "iss": "https://issuer.example.com",
            "aud": "agenttrust-api",
            "exp": int(time.time()) + 300,
        },
        private_pem,
        algorithm="RS256",
    )

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401
    assert "missing required claim" in response.json()["detail"].lower()


def test_missing_verification_configuration_returns_503(monkeypatch) -> None:
    monkeypatch.delenv("JWT_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("JWT_JWKS_URL", raising=False)
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": "Bearer fake-token"})

    assert response.status_code == 503


def test_malformed_token_in_jwks_mode_returns_401(monkeypatch) -> None:
    class _FakeJwksClient:
        def get_signing_key_from_jwt(self, _token: str):
            raise jwt.DecodeError("Not enough segments")

    monkeypatch.delenv("JWT_PUBLIC_KEY", raising=False)
    monkeypatch.setenv("JWT_JWKS_URL", "https://issuer.example.com/.well-known/jwks.json")
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")
    monkeypatch.setattr("app.auth._jwks_client", lambda _url, _enforce_https: _FakeJwksClient())

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": "Bearer malformed.jwt"})

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid token"


def test_jwks_resolution_failure_returns_503(monkeypatch) -> None:
    class _FakeJwksClient:
        def get_signing_key_from_jwt(self, _token: str):
            raise PyJWKClientError("jwks unavailable")

    monkeypatch.delenv("JWT_PUBLIC_KEY", raising=False)
    monkeypatch.setenv("JWT_JWKS_URL", "https://issuer.example.com/.well-known/jwks.json")
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")
    monkeypatch.setattr("app.auth._jwks_client", lambda _url, _enforce_https: _FakeJwksClient())

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": "Bearer header.payload.sig"})

    assert response.status_code == 503
    assert response.json()["detail"] == "Unable to resolve signing key from JWKS"


def test_jwks_https_redirect_downgrade_is_blocked() -> None:
    from app.auth import _HttpsOnlyRedirectHandler

    handler = _HttpsOnlyRedirectHandler(enforce_https=True)
    request = Request("https://issuer.example.com/.well-known/jwks.json")

    with pytest.raises(InsecureJwksRedirectError):
        handler.redirect_request(
            request,
            fp=None,
            code=302,
            msg="Found",
            headers={"Location": "http://issuer.example.com/jwks"},
            newurl="http://issuer.example.com/jwks",
        )


def test_safe_jwks_client_normalizes_http_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FailingOpener:
        def open(self, _url: str, *, timeout: float):
            assert timeout == 5.0
            raise HTTPError(_url, 503, "service unavailable", hdrs=None, fp=None)

    monkeypatch.setattr("app.auth._build_secure_jwks_opener", lambda enforce_https: _FailingOpener())
    client = _SafePyJWKClient("https://issuer.example.com/jwks", enforce_https=True)

    with pytest.raises(PyJWKClientError, match="Unable to fetch or parse JWKS data"):
        client.fetch_data()


def test_safe_jwks_client_normalizes_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Response:
        def __enter__(self):
            return io.StringIO("{not-json")

        def __exit__(self, _exc_type, _exc, _tb):
            return False

    class _Opener:
        def open(self, _url: str, *, timeout: float):
            assert timeout == 5.0
            return _Response()

    monkeypatch.setattr("app.auth._build_secure_jwks_opener", lambda enforce_https: _Opener())
    client = _SafePyJWKClient("https://issuer.example.com/jwks", enforce_https=True)

    with pytest.raises(PyJWKClientError, match="Unable to fetch or parse JWKS data"):
        client.fetch_data()


def test_jwks_insecure_redirect_maps_to_503(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeJwksClient:
        def get_signing_key_from_jwt(self, _token: str):
            raise InsecureJwksRedirectError("downgrade redirect blocked")

    monkeypatch.delenv("JWT_PUBLIC_KEY", raising=False)
    monkeypatch.setenv("JWT_JWKS_URL", "https://issuer.example.com/.well-known/jwks.json")
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")
    monkeypatch.setattr("app.auth._jwks_client", lambda _url, _enforce_https: _FakeJwksClient())

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": "Bearer header.payload.sig"})

    assert response.status_code == 503
    assert response.json()["detail"] == "Insecure JWKS redirect blocked"


def test_safe_jwks_client_normalizes_url_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    class _FailingOpener:
        def open(self, _url: str, *, timeout: float):
            assert timeout == 5.0
            raise URLError("timed out")

    monkeypatch.setattr("app.auth._build_secure_jwks_opener", lambda enforce_https: _FailingOpener())
    client = _SafePyJWKClient("https://issuer.example.com/jwks", enforce_https=True)

    with pytest.raises(PyJWKClientError, match="Unable to fetch or parse JWKS data"):
        client.fetch_data()


def test_invalid_static_public_key_returns_503(monkeypatch) -> None:
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    monkeypatch.setenv("JWT_PUBLIC_KEY", "not-a-valid-public-key")
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")
    monkeypatch.setattr("app.auth.jwt.decode", lambda *args, **kwargs: (_ for _ in ()).throw(jwt.InvalidKeyError("bad key")))

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": "Bearer header.payload.sig"})

    assert response.status_code == 503
    assert response.json()["detail"] == "JWT verification key is invalid"


def test_malformed_jwks_set_returns_503(monkeypatch) -> None:
    class _FakeJwksClient:
        def get_signing_key_from_jwt(self, _token: str):
            raise PyJWKSetError("malformed jwks set")

    monkeypatch.delenv("JWT_PUBLIC_KEY", raising=False)
    monkeypatch.setenv("JWT_JWKS_URL", "https://issuer.example.com/.well-known/jwks.json")
    monkeypatch.setenv("JWT_ISSUER", "https://issuer.example.com")
    monkeypatch.setenv("JWT_AUDIENCE", "agenttrust-api")
    monkeypatch.setenv("JWT_ALGORITHM", "RS256")
    monkeypatch.setattr("app.auth._jwks_client", lambda _url, _enforce_https: _FakeJwksClient())

    client = TestClient(create_app())
    response = client.get("/api/whoami", headers={"Authorization": "Bearer header.payload.sig"})

    assert response.status_code == 503
    assert response.json()["detail"] == "Malformed JWKS response"
