"""Health checks, OpenAPI contract, migrations and log hygiene."""

import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor

import anyio.to_thread
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import inspect, text

from client_portal.auth.tokens import InvalidTokenError
from client_portal.config import Settings
from client_portal.log import RedactingFilter, redact
from client_portal.main import create_app
from client_portal.models import Base, ProjectStatus, Role
from client_portal.services.invitations import create_invitation, revoke_invitation
from tests.conftest import alembic_config
from tests.factories import TokenFactory, add_member, add_org, add_user, bearer


def test_liveness(client: TestClient) -> None:
    assert client.get("/health/live").json() == {"status": "ok"}


def test_liveness_answers_while_every_worker_thread_is_busy(client: TestClient) -> None:
    release = threading.Event()

    class HangingValidator:
        def validate(self, token: str) -> None:
            entered.set()
            release.wait(10)
            raise InvalidTokenError("released")

    async def limit_worker_threads() -> None:
        anyio.to_thread.current_default_thread_limiter().total_tokens = 1

    entered = threading.Event()
    client.portal.call(limit_worker_threads)
    client.app.state.token_validator = HangingValidator()
    with ThreadPoolExecutor(max_workers=2) as pool:
        try:
            busy = pool.submit(client.get, "/v1/me", headers=bearer("x"))
            assert entered.wait(5)
            live = pool.submit(client.get, "/health/live")
            assert live.result(timeout=2).json() == {"status": "ok"}
            assert not busy.done()
        finally:
            release.set()


def test_readiness_with_database(client: TestClient) -> None:
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_readiness_without_database_is_503(settings: Settings, validator) -> None:
    unreachable = settings.model_copy(
        update={"database_url": SecretStr("postgresql+psycopg://nobody:x@127.0.0.1:1/none")}
    )
    with TestClient(create_app(unreachable, token_validator=validator)) as client:
        assert client.get("/health/live").status_code == 200
        response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}


def test_unknown_route_uses_error_schema(client: TestClient) -> None:
    response = client.get("/v1/nope")
    assert response.status_code == 404
    assert response.json() == {"code": "not_found", "message": "Not Found"}


def test_openapi_documents_pkce_login_and_errors(client: TestClient, settings: Settings) -> None:
    schema = client.get("/openapi.json").json()
    flow = schema["components"]["securitySchemes"]["keycloak"]["flows"]["authorizationCode"]
    assert flow["authorizationUrl"] == f"{settings.oidc_issuer}/protocol/openid-connect/auth"
    assert flow["tokenUrl"] == f"{settings.oidc_issuer}/protocol/openid-connect/token"

    patch = schema["paths"]["/v1/organizations/{org_id}/projects/{project_id}"]["patch"]
    assert {"200", "401", "403", "404", "422"} <= set(patch["responses"])
    accept = schema["paths"]["/v1/invitations/accept"]["post"]
    assert {"200", "401", "403", "404", "409", "410"} <= set(accept["responses"])
    assert "parameters" not in accept  # the code is never a URL parameter
    revoke = schema["paths"]["/v1/organizations/{org_id}/invitations/{invitation_id}"]["delete"]
    assert {"204", "401", "403", "404", "409"} <= set(revoke["responses"])

    docs = client.get("/docs").text
    assert '"usePkceWithAuthorizationCodeGrant": true' in docs
    assert '"clientId": "client-portal-swagger"' in docs


def test_models_match_migrations(engine) -> None:
    with engine.connect() as connection:
        diff = compare_metadata(
            MigrationContext.configure(connection, opts={"compare_type": True}), Base.metadata
        )
    assert diff == []


def _check_constraints(connection, schema: str) -> dict[str, list[str]]:
    # By table and definition, not by name: the names in 0001 carry the ck_ prefix twice.
    inspector = inspect(connection)
    return {
        table: sorted(c["sqltext"] for c in inspector.get_check_constraints(table, schema=schema))
        for table in Base.metadata.tables
    }


def test_check_constraints_match_migrations_and_enums(engine) -> None:
    """compare_metadata does not look at CHECK constraints. Create the models in a scratch
    schema and compare what PostgreSQL reports for both; the rollback removes the schema."""
    with engine.connect() as connection:
        migrated = _check_constraints(connection, "public")
        connection.execute(text("CREATE SCHEMA from_models"))
        Base.metadata.create_all(
            connection.execution_options(schema_translate_map={None: "from_models"})
        )
        modelled = _check_constraints(connection, "from_models")
        connection.rollback()
    assert modelled == migrated

    def allowed_values(table: str, column: str) -> set[str]:
        (definition,) = (d for d in migrated[table] if d.startswith(f"{column} = ANY"))
        return set(re.findall(r"'(\w+)'", definition))

    assert allowed_values("memberships", "role") == set(Role)
    assert allowed_values("invitations", "role") == set(Role)
    assert allowed_values("projects", "status") == set(ProjectStatus)


def test_migrations_downgrade_and_upgrade_cleanly(engine) -> None:
    with engine.begin() as connection:
        command.downgrade(alembic_config(connection), "base")
        assert set(inspect(connection).get_table_names()) == {"alembic_version"}
        command.upgrade(alembic_config(connection), "head")
        assert {"users", "organizations", "memberships", "projects", "invitations"} <= set(
            inspect(connection).get_table_names()
        )


def test_downgrade_does_not_bring_revoked_invitations_back(session_factory, engine) -> None:
    admin = add_user(session_factory, "admin")
    org_id = add_org(session_factory, "Acme")
    add_member(session_factory, org_id, admin, Role.admin)
    invited = {"user_id": admin.id, "org_id": org_id, "role": Role.viewer}
    with session_factory() as session:
        revoked = create_invitation(session, email="x@example.org", **invited).invitation
        valid = create_invitation(session, email="y@example.org", **invited).invitation
        revoke_invitation(session, user_id=admin.id, org_id=org_id, invitation_id=revoked.id)

    with engine.begin() as connection:
        command.downgrade(alembic_config(connection), "0001")
        still_valid = connection.scalars(
            text("SELECT id FROM invitations WHERE accepted_at IS NULL AND expires_at > now()")
        ).all()
        command.upgrade(alembic_config(connection), "head")
    assert still_valid == [valid.id]


def test_redaction_patterns() -> None:
    assert "eyJ" not in redact("token eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl here")
    assert redact("Authorization: Bearer abc.def-ghi") == "Authorization: Bearer [REDACTED]"
    assert redact("GET /docs/oauth2-redirect?code=xyz&state=abc") == (
        "GET /docs/oauth2-redirect?code=[REDACTED]&state=[REDACTED]"
    )


def test_redacting_filter_keeps_access_log_argument_shape() -> None:
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:1", "GET", "/docs/oauth2-redirect?code=secret", "1.1", 200), None,
    )  # fmt: skip
    RedactingFilter().filter(record)
    assert record.args[2] == "/docs/oauth2-redirect?code=[REDACTED]"
    assert record.args[4] == 200


def test_tokens_and_invitation_codes_never_reach_logs(
    client: TestClient, tokens: TokenFactory, session_factory, caplog
) -> None:
    admin = add_user(session_factory, "admin")
    org_id = add_org(session_factory, "Acme")
    add_member(session_factory, org_id, admin, Role.admin)
    token = tokens.for_person(admin)
    bad_token = tokens.for_person(admin, expires_in=-10)

    with caplog.at_level(logging.DEBUG):
        code = client.post(
            f"/v1/organizations/{org_id}/invitations",
            json={"email": "new@example.org"},
            headers=bearer(token),
        ).json()["code"]
        client.post("/v1/invitations/accept", json={"code": code}, headers=bearer(bad_token))
        invitee = tokens("new-sub", email="new@example.org")
        client.post("/v1/invitations/accept", json={"code": code}, headers=bearer(invitee))
        client.post("/v1/invitations/accept", json={"code": code}, headers=bearer(invitee))

    assert "Rejected access token: ExpiredSignatureError" in caplog.text
    for secret in (token, bad_token, invitee, code):
        assert secret not in caplog.text
