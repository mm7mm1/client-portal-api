import time

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from client_portal.auth.tokens import InvalidTokenError, JWKSCache, KeySetUnavailableError
from client_portal.config import Settings
from client_portal.main import create_app
from client_portal.models import User
from client_portal.services import users
from tests.factories import TEST_ISSUER, SigningKey, TokenFactory, bearer


def _assert_invalid_token(response) -> None:
    assert response.status_code == 401
    assert response.json()["code"] == "invalid_token"
    assert response.headers["www-authenticate"] == 'Bearer error="invalid_token"'


def test_missing_token_is_401(client: TestClient) -> None:
    response = client.get("/v1/me")
    assert response.status_code == 401
    assert response.json() == {
        "code": "not_authenticated",
        "message": "Bearer access token is required",
    }
    assert response.headers["www-authenticate"] == "Bearer"


def test_non_bearer_scheme_is_401(client: TestClient) -> None:
    response = client.get("/v1/me", headers={"Authorization": "Basic dXNlcjpwYXNz"})
    assert response.status_code == 401
    assert response.json()["code"] == "not_authenticated"


def test_malformed_token_is_401(client: TestClient) -> None:
    _assert_invalid_token(client.get("/v1/me", headers=bearer("not-a-jwt")))


def test_expired_token_is_401(client: TestClient, tokens: TokenFactory) -> None:
    _assert_invalid_token(client.get("/v1/me", headers=bearer(tokens("u1", expires_in=-60))))


def test_token_signed_with_unknown_key_material_is_401(
    client: TestClient, tokens: TokenFactory, foreign_key: SigningKey
) -> None:
    forged = tokens("u1", key=foreign_key)  # same kid, different private key
    _assert_invalid_token(client.get("/v1/me", headers=bearer(forged)))


def test_unknown_kid_is_401(client: TestClient, tokens: TokenFactory) -> None:
    other = SigningKey.generate(kid="rotated-away")
    _assert_invalid_token(client.get("/v1/me", headers=bearer(tokens("u1", key=other))))


def test_wrong_issuer_is_401(client: TestClient, tokens: TokenFactory) -> None:
    token = tokens("u1", issuer="https://evil.example.test/realms/client-portal")
    _assert_invalid_token(client.get("/v1/me", headers=bearer(token)))


def test_wrong_audience_is_401(client: TestClient, tokens: TokenFactory) -> None:
    token = tokens("u1", audience="some-other-api")
    _assert_invalid_token(client.get("/v1/me", headers=bearer(token)))


def test_audience_list_containing_api_is_accepted(client: TestClient, tokens: TokenFactory) -> None:
    token = tokens("u1", audience=["account", "client-portal-api"])
    assert client.get("/v1/me", headers=bearer(token)).status_code == 200


def test_token_not_yet_valid_is_401(client: TestClient, tokens: TokenFactory) -> None:
    token = tokens("u1", not_before=int(time.time()) + 120)
    _assert_invalid_token(client.get("/v1/me", headers=bearer(token)))


def test_nbf_in_the_past_is_accepted(client: TestClient, tokens: TokenFactory) -> None:
    token = tokens("u1", not_before=int(time.time()) - 10)
    assert client.get("/v1/me", headers=bearer(token)).status_code == 200


@pytest.mark.parametrize("claim", ["exp", "sub", "iss", "aud"])
def test_required_claims(client: TestClient, tokens: TokenFactory, claim: str) -> None:
    _assert_invalid_token(client.get("/v1/me", headers=bearer(tokens("u1", omit=(claim,)))))


def test_symmetric_algorithm_is_rejected(client: TestClient, signing_key: SigningKey) -> None:
    now = int(time.time())
    claims = {"iss": TEST_ISSUER, "sub": "u1", "aud": "client-portal-api", "exp": now + 60}
    token = jwt.encode(
        claims, "a-shared-secret-of-sufficient-length!!", algorithm="HS256",
        headers={"kid": signing_key.kid},
    )  # fmt: skip
    _assert_invalid_token(client.get("/v1/me", headers=bearer(token)))


def test_unsigned_token_is_rejected(client: TestClient, signing_key: SigningKey) -> None:
    claims = {"iss": TEST_ISSUER, "sub": "u1", "aud": "client-portal-api",
              "exp": int(time.time()) + 60}  # fmt: skip
    token = jwt.encode(claims, None, algorithm="none", headers={"kid": signing_key.kid})
    _assert_invalid_token(client.get("/v1/me", headers=bearer(token)))


def test_first_authenticated_request_creates_the_user_once(
    client: TestClient, tokens: TokenFactory, session_factory
) -> None:
    token = tokens("new-subject", email="New.Person@Example.org")
    first = client.get("/v1/me", headers=bearer(token))
    second = client.get("/v1/me", headers=bearer(token))

    assert first.status_code == second.status_code == 200
    body = first.json()
    assert body["id"] == second.json()["id"]
    assert body["issuer"] == TEST_ISSUER
    assert body["subject"] == "new-subject"
    assert body["email"] == "new.person@example.org"
    assert body["memberships"] == []
    with session_factory() as session, session.begin():
        assert session.scalar(select(func.count()).select_from(User)) == 1


def test_same_subject_from_another_issuer_is_another_user(session_factory) -> None:
    with session_factory() as session:
        first = users.get_or_create_user(session, issuer=TEST_ISSUER, subject="s", email=None)
        other = users.get_or_create_user(
            session, issuer="https://other.example.test", subject="s", email=None
        )
        again = users.get_or_create_user(session, issuer=TEST_ISSUER, subject="s", email=None)
    assert first.id != other.id
    assert first.id == again.id


def test_jwks_outage_without_cached_keys_is_503(
    settings: Settings, session_factory, tokens: TokenFactory, validator
) -> None:
    def broken_fetch():
        raise ConnectionError("keycloak down")

    validator._keys = JWKSCache(broken_fetch, ttl_seconds=60, min_refresh_interval_seconds=0)
    with TestClient(create_app(settings, token_validator=validator)) as client:
        response = client.get("/v1/me", headers=bearer(tokens("u1")))
    assert response.status_code == 503
    assert response.json()["code"] == "auth_unavailable"


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_jwks_cache_refetches_on_rotation_and_keeps_stale_keys_on_outage() -> None:
    old, new = SigningKey.generate("old"), SigningKey.generate("new")
    documents = [{"keys": [old.public_jwk()]}, {"keys": [old.public_jwk(), new.public_jwk()]}]
    calls = []

    def fetch():
        calls.append(1)
        if len(calls) > len(documents):
            raise ConnectionError("down")
        return documents[len(calls) - 1]

    clock = _Clock()
    cache = JWKSCache(fetch, ttl_seconds=600, min_refresh_interval_seconds=30, clock=clock)
    assert cache.get("old").key_id == "old"
    assert len(calls) == 1

    clock.now += 31
    assert cache.get("new").key_id == "new"  # unknown kid triggers one refetch
    assert len(calls) == 2

    clock.now += 601
    assert cache.get("old").key_id == "old"  # TTL refresh fails, stale keys still serve
    assert len(calls) == 3


def test_jwks_cache_without_any_keys_raises() -> None:
    def fetch():
        raise ConnectionError("down")

    cache = JWKSCache(fetch, ttl_seconds=60, min_refresh_interval_seconds=0)
    with pytest.raises(KeySetUnavailableError):
        cache.get("any")


def test_jwks_encryption_keys_are_ignored() -> None:
    key = SigningKey.generate("enc-key")
    document = {"keys": [{**key.public_jwk(), "use": "enc", "alg": "RSA-OAEP"}]}
    cache = JWKSCache(lambda: document, ttl_seconds=60, min_refresh_interval_seconds=0)
    with pytest.raises(InvalidTokenError, match="unknown signing key"):
        cache.get("enc-key")


@pytest.mark.parametrize("algorithms", ["HS256", "none", "RS256,HS512"])
def test_settings_refuse_symmetric_or_none_algorithms(algorithms: str) -> None:
    with pytest.raises(ValueError, match="unsupported signing algorithms"):
        Settings(
            database_url="postgresql+psycopg://x@localhost/x",
            oidc_issuer=TEST_ISSUER,
            oidc_jwks_url="http://x/certs",
            oidc_algorithms=algorithms,
        )
