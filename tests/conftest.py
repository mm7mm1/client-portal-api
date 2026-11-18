"""Integration test fixtures: a real PostgreSQL database migrated with Alembic, real token
validation with locally generated RSA keys in place of Keycloak's JWKS endpoint."""

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from client_portal.auth.tokens import JWKSCache, TokenValidator
from client_portal.config import Settings
from client_portal.db import create_db_engine, create_session_factory
from client_portal.main import create_app
from tests.factories import TEST_AUDIENCE, TEST_ISSUER, SigningKey, TokenFactory

ROOT = Path(__file__).resolve().parent.parent
TABLES = ("invitations", "projects", "memberships", "organizations", "users")


def alembic_config(connection) -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.attributes["connection"] = connection
    config.attributes["configure_logger"] = False
    return config


def _ensure_database(url: str) -> None:
    target = make_url(url)
    admin = create_engine(target.set(database="postgres"), isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as connection:
            exists = connection.scalar(
                text("SELECT 1 FROM pg_database WHERE datname = :name"),
                {"name": target.database},
            )
            if not exists:
                connection.execute(text(f'CREATE DATABASE "{target.database}"'))
    finally:
        admin.dispose()


@pytest.fixture(scope="session")
def database_url() -> str:
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.exit("TEST_DATABASE_URL is not set (see .env.example)", returncode=2)
    _ensure_database(url)
    return url


@pytest.fixture(scope="session")
def engine(database_url: str) -> Iterator[Engine]:
    engine = create_db_engine(database_url)
    with engine.begin() as connection:
        command.upgrade(alembic_config(connection), "head")
    yield engine
    engine.dispose()


@pytest.fixture
def session_factory(engine: Engine) -> sessionmaker[Session]:
    with engine.begin() as connection:
        connection.execute(text(f"TRUNCATE {', '.join(TABLES)} CASCADE"))
    return create_session_factory(engine)


@pytest.fixture(scope="session")
def signing_key() -> SigningKey:
    return SigningKey.generate(kid="test-key-1")


@pytest.fixture(scope="session")
def foreign_key() -> SigningKey:
    """Same kid as the trusted key, different key material: a forged signature."""
    return SigningKey.generate(kid="test-key-1")


@pytest.fixture
def tokens(signing_key: SigningKey) -> TokenFactory:
    return TokenFactory(signing_key)


@pytest.fixture
def settings(database_url: str) -> Settings:
    return Settings(
        database_url=database_url,
        oidc_issuer=TEST_ISSUER,
        oidc_jwks_url="http://keycloak.invalid/certs",
        oidc_audience=TEST_AUDIENCE,
        jwt_leeway_seconds=0,
    )


@pytest.fixture
def jwks_document(signing_key: SigningKey) -> dict:
    return {"keys": [signing_key.public_jwk()]}


@pytest.fixture
def validator(settings: Settings, jwks_document: dict) -> TokenValidator:
    cache = JWKSCache(lambda: jwks_document, ttl_seconds=300, min_refresh_interval_seconds=0)
    return TokenValidator(
        issuer=settings.oidc_issuer,
        audience=settings.oidc_audience,
        algorithms=settings.allowed_algorithms,
        keys=cache,
        leeway_seconds=settings.jwt_leeway_seconds,
    )


@pytest.fixture
def client(
    settings: Settings, validator: TokenValidator, session_factory: sessionmaker[Session]
) -> Iterator[TestClient]:
    app = create_app(settings, token_validator=validator)
    with TestClient(app) as test_client:
        yield test_client
