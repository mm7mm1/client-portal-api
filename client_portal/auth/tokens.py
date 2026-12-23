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
from client_portal.db import is_storable_text

logger = logging.getLogger(__name__)

JWKSFetcher = Callable[[], Mapping[str, Any]]

# How long a token with a just rotated key waits for a fetch that another request started.
ROTATION_WAIT_SECONDS = 1.0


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
    (key rotation), but no more often than `min_refresh_interval_seconds`, whether or not
    the last fetch succeeded.

    The fetch never runs under the lock, so an identity provider that accepts connections
    and then hangs delays only the caller that started the fetch. Everyone whose key is
    cached is served at once, past the TTL too. A caller whose key is not cached waits for
    the running fetch, for a bounded time."""

    def __init__(
        self,
        fetch: JWKSFetcher,
        *,
        ttl_seconds: float,
        min_refresh_interval_seconds: float,
        first_load_wait_seconds: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self._ttl = ttl_seconds
        self._min_interval = min_refresh_interval_seconds
        self._first_load_wait = first_load_wait_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._no_fetch_running = threading.Event()
        self._no_fetch_running.set()
        self._keys: dict[str, jwt.PyJWK] | None = None
        self._fetched_at = 0.0
        self._last_attempt: float | None = None

    def get(self, kid: str) -> jwt.PyJWK:
        with self._lock:
            now = self._clock()
            cached = self._keys is not None and kid in self._keys
            expired = now - self._fetched_at >= self._ttl
            starts_fetch = (
                (expired or not cached)
                and self._no_fetch_running.is_set()
                and self._may_refresh(now)
            )
            if starts_fetch:
                self._last_attempt = now
                self._no_fetch_running.clear()
            # Counted from the start of the fetch, not from the caller's arrival: once a
            # fetch is known to hang, later callers with an unknown key do not queue up.
            patience = self._first_load_wait if self._keys is None else ROTATION_WAIT_SECONDS
            wait_seconds = max(0.0, self._last_attempt + patience - now)

        if starts_fetch:
            self._refresh(now)
        elif not cached:
            self._no_fetch_running.wait(wait_seconds)

        # Read before the keys: a fetch that ends in between has already stored its result.
        still_fetching = not self._no_fetch_running.is_set()
        keys = self._keys
        if keys is None:
            raise KeySetUnavailableError("signing keys are unavailable")
        if kid not in keys:
            if still_fetching:
                # The key may be in the answer that has not arrived: not proof of a bad token.
                raise KeySetUnavailableError("signing keys are being refreshed")
            raise InvalidTokenError("unknown signing key id")
        return keys[kid]

    def _may_refresh(self, now: float) -> bool:
        return self._last_attempt is None or now - self._last_attempt >= self._min_interval

    def _refresh(self, now: float) -> None:
        try:
            keys = _parse_jwks(self._fetch())
            if not keys:
                raise ValueError("the JWKS document contains no signing keys")
            with self._lock:
                self._keys = keys
                self._fetched_at = now
        except Exception as exc:
            # Keep serving stale keys during an identity provider outage.
            logger.warning("JWKS refresh failed: %s", type(exc).__name__)
        finally:
            self._no_fetch_running.set()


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
            first_load_wait_seconds=settings.jwks_timeout_seconds,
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
        if not isinstance(subject, str) or not subject or not is_storable_text(subject):
            raise InvalidTokenError("invalid subject")
        email = claims.get("email")
        if not isinstance(email, str) or not email or not is_storable_text(email):
            email = None
        return TokenClaims(
            issuer=claims["iss"],
            subject=subject,
            email=email,
            email_verified=claims.get("email_verified") is True,
        )
