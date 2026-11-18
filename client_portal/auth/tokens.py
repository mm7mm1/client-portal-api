"""Access token validation against a JWKS endpoint."""

import logging
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx2
import jwt

from client_portal.config import Settings

logger = logging.getLogger(__name__)

JWKSFetcher = Callable[[], Mapping[str, Any]]


class InvalidTokenError(Exception):
    """The token must be rejected with 401. `reason` is safe to log; the token is not."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class KeySetUnavailableError(Exception):
    """No signing keys could be loaded, so no token can be validated right now."""


@dataclass(frozen=True)
class TokenClaims:
    issuer: str
    subject: str
    email: str | None
    email_verified: bool


def http_jwks_fetcher(url: str, timeout_seconds: float) -> JWKSFetcher:
    def fetch() -> Mapping[str, Any]:
        response = httpx2.get(url, timeout=timeout_seconds, follow_redirects=False)
        response.raise_for_status()
        return response.json()

    return fetch


def _parse_jwks(document: Mapping[str, Any]) -> dict[str, jwt.PyJWK]:
    keys: dict[str, jwt.PyJWK] = {}
    for entry in document.get("keys", []):
        # Keycloak also publishes encryption keys (use=enc); only signing keys matter here.
        if not isinstance(entry, dict) or entry.get("use", "sig") != "sig":
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str):
            continue
        try:
            keys[kid] = jwt.PyJWK(entry)
        except jwt.PyJWTError:
            continue
    return keys


class JWKSCache:
    """Caches signing keys; refetches on TTL expiry or when an unknown `kid` shows up
    (key rotation), but no more often than `min_refresh_interval_seconds`."""

    def __init__(
        self,
        fetch: JWKSFetcher,
        *,
        ttl_seconds: float,
        min_refresh_interval_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self._ttl = ttl_seconds
        self._min_interval = min_refresh_interval_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, jwt.PyJWK] | None = None
        self._fetched_at = 0.0
        self._last_attempt: float | None = None

    def get(self, kid: str) -> jwt.PyJWK:
        with self._lock:
            now = self._clock()
            if self._keys is None or now - self._fetched_at >= self._ttl:
                self._refresh(now)
            key = (self._keys or {}).get(kid)
            if key is None and self._may_refresh(now):
                self._refresh(now)
                key = (self._keys or {}).get(kid)
        if key is None:
            raise InvalidTokenError("unknown signing key id")
        return key

    def _may_refresh(self, now: float) -> bool:
        return self._last_attempt is None or now - self._last_attempt >= self._min_interval

    def _refresh(self, now: float) -> None:
        self._last_attempt = now
        try:
            keys = _parse_jwks(self._fetch())
        except Exception as exc:
            # Keep serving stale keys during an identity provider outage.
            logger.warning("JWKS refresh failed: %s", type(exc).__name__)
            if self._keys is None:
                raise KeySetUnavailableError("signing keys are unavailable") from exc
            return
        self._keys = keys
        self._fetched_at = now


class TokenValidator:
    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        algorithms: list[str],
        keys: JWKSCache,
        leeway_seconds: int = 0,
    ) -> None:
        self._issuer = issuer
        self._audience = audience
        self._algorithms = frozenset(algorithms)
        self._keys = keys
        self._leeway = leeway_seconds

    @classmethod
    def from_settings(cls, settings: Settings) -> "TokenValidator":
        cache = JWKSCache(
            http_jwks_fetcher(settings.oidc_jwks_url, settings.jwks_timeout_seconds),
            ttl_seconds=settings.jwks_cache_ttl_seconds,
            min_refresh_interval_seconds=settings.jwks_min_refresh_interval_seconds,
        )
        return cls(
            issuer=settings.oidc_issuer,
            audience=settings.oidc_audience,
            algorithms=settings.allowed_algorithms,
            keys=cache,
            leeway_seconds=settings.jwt_leeway_seconds,
        )

    def validate(self, token: str) -> TokenClaims:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidTokenError("malformed token") from exc

        algorithm = header.get("alg")
        if algorithm not in self._algorithms:
            raise InvalidTokenError("signing algorithm not allowed")
        kid = header.get("kid")
        if not isinstance(kid, str):
            raise InvalidTokenError("missing key id")

        signing_key = self._keys.get(kid)
        if signing_key.algorithm_name != algorithm:
            raise InvalidTokenError("algorithm does not match the signing key")

        try:
            claims = jwt.decode(
                token,
                key=signing_key.key,
                algorithms=[algorithm],
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                # nbf and iat are verified whenever present.
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise InvalidTokenError(type(exc).__name__) from exc

        subject = claims["sub"]
        if not isinstance(subject, str) or not subject:
            raise InvalidTokenError("invalid subject")
        email = claims.get("email")
        return TokenClaims(
            issuer=claims["iss"],
            subject=subject,
            email=email if isinstance(email, str) and email else None,
            email_verified=claims.get("email_verified") is True,
        )
