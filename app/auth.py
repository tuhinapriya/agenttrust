import json
from functools import lru_cache
from typing import Annotated, Any
from urllib.error import URLError
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClientError
from jwt.exceptions import InvalidKeyError, PyJWKSetError

from app.config import get_settings

security = HTTPBearer(auto_error=False)
JWKS_FETCH_TIMEOUT_SECONDS = 5.0


class InsecureJwksRedirectError(RuntimeError):
    pass


class _HttpsOnlyRedirectHandler(HTTPRedirectHandler):
    def __init__(self, *, enforce_https: bool) -> None:
        self.enforce_https = enforce_https
        super().__init__()

    def redirect_request(
        self,
        req: Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> Request | None:
        target_url = urljoin(req.full_url, newurl)
        if self.enforce_https and urlparse(target_url).scheme != "https":
            raise InsecureJwksRedirectError(
                "Blocked insecure redirect while fetching JWKS. "
                "Keep all JWKS endpoints and redirects on HTTPS."
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_secure_jwks_opener(*, enforce_https: bool):
    return build_opener(_HttpsOnlyRedirectHandler(enforce_https=enforce_https))


class _SafePyJWKClient(jwt.PyJWKClient):
    def __init__(self, uri: str, *, enforce_https: bool) -> None:
        super().__init__(uri)
        self._enforce_https = enforce_https

    def fetch_data(self) -> Any:
        if self._enforce_https and urlparse(self.uri).scheme != "https":
            raise InsecureJwksRedirectError(
                "JWKS URL must use HTTPS when ENFORCE_HTTPS_JWKS is true."
            )

        try:
            with _build_secure_jwks_opener(enforce_https=self._enforce_https).open(
                self.uri, timeout=JWKS_FETCH_TIMEOUT_SECONDS
            ) as response:
                return json.load(response)
        except InsecureJwksRedirectError:
            raise
        except (URLError, TimeoutError, json.JSONDecodeError, OSError, ValueError) as exc:
            raise PyJWKClientError("Unable to fetch or parse JWKS data") from exc


@lru_cache(maxsize=8)
def _jwks_client(jwks_url: str, enforce_https: bool) -> jwt.PyJWKClient:
    return _SafePyJWKClient(jwks_url, enforce_https=enforce_https)


def _get_verification_key(token: str) -> str:
    settings = get_settings()
    if settings.jwt_public_key:
        return settings.jwt_public_key
    if settings.jwt_jwks_url:
        try:
            return _jwks_client(
                settings.jwt_jwks_url, settings.enforce_https_jwks
            ).get_signing_key_from_jwt(token).key
        except jwt.DecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token",
            ) from exc
        except InsecureJwksRedirectError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Insecure JWKS redirect blocked",
            ) from exc
        except PyJWKSetError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Malformed JWKS response",
            ) from exc
        except PyJWKClientError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Unable to resolve signing key from JWKS",
            ) from exc
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="JWT verification is not configured",
    )


def validate_jwt_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    verification_key = _get_verification_key(token)

    try:
        payload = jwt.decode(
            token,
            verification_key,
            algorithms=[settings.jwt_algorithm],
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        ) from exc
    except jwt.MissingRequiredClaimError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Token is missing required claim: {exc.claim}",
        ) from exc
    except InvalidKeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="JWT verification key is invalid",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        ) from exc

    subject = payload.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token is missing subject claim",
        )

    return payload


def require_agent_identity(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security)],
) -> dict[str, Any]:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )

    return validate_jwt_token(credentials.credentials)
