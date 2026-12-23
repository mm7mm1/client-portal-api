"""What clients and the log see when the database fails or the input cannot be stored."""

import socket
import threading
import time
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

from client_portal import db
from client_portal.config import Settings
from client_portal.main import create_app
from client_portal.models import Role
from client_portal.services import users
from tests.factories import TokenFactory, add_member, add_org, add_project, add_user, bearer

DATABASE_UNAVAILABLE = {
    "code": "database_unavailable",
    "message": "The database is temporarily unavailable",
}


def _with_database(settings: Settings, url: str) -> Settings:
    return settings.model_copy(update={"database_url": SecretStr(url)})


def test_unreachable_database_is_a_json_503(
    settings: Settings, validator, tokens: TokenFactory
) -> None:
    unreachable = _with_database(settings, "postgresql+psycopg://nobody:x@127.0.0.1:1/none")
    with TestClient(
        create_app(unreachable, token_validator=validator), raise_server_exceptions=False
    ) as client:
        response = client.get("/v1/me", headers=bearer(tokens("u1")))
    assert response.status_code == 503
    assert response.json() == DATABASE_UNAVAILABLE


def test_unexpected_error_is_a_json_500_without_details(
    settings: Settings, validator, tokens: TokenFactory, session_factory, monkeypatch
) -> None:
    def broken(*_args, **_kwargs):
        raise RuntimeError("internal detail")

    monkeypatch.setattr(users, "list_memberships", broken)
    with TestClient(
        create_app(settings, token_validator=validator), raise_server_exceptions=False
    ) as client:
        response = client.get("/v1/me", headers=bearer(tokens("u1")))
    assert response.status_code == 500
    assert response.json() == {"code": "internal_error", "message": "Internal server error"}


class FreezableProxy:
    """TCP proxy in front of PostgreSQL. While frozen it accepts and acknowledges
    everything and forwards nothing, like a stopped server process behind a live kernel."""

    def __init__(self, host: str, port: int) -> None:
        self._target = (host, port)
        self._flowing = threading.Event()
        self._flowing.set()
        self._sockets: list[socket.socket] = []
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def freeze(self) -> None:
        self._flowing.clear()

    def thaw(self) -> None:
        self._flowing.set()

    def close(self) -> None:
        self.thaw()
        for sock in (self._listener, *self._sockets):
            sock.close()

    def _accept(self) -> None:
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            server = socket.create_connection(self._target)
            self._sockets += [client, server]
            for source, sink in ((client, server), (server, client)):
                threading.Thread(target=self._pump, args=(source, sink), daemon=True).start()

    def _pump(self, source: socket.socket, sink: socket.socket) -> None:
        try:
            while data := source.recv(65536):
                self._flowing.wait()
                sink.sendall(data)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            return


@pytest.fixture
def proxy(database_url: str) -> Iterator[FreezableProxy]:
    target = make_url(database_url)
    proxy = FreezableProxy(target.host or "localhost", target.port or 5432)
    yield proxy
    proxy.close()


def test_frozen_database_is_a_bounded_503_and_recovers(
    settings: Settings,
    validator,
    tokens: TokenFactory,
    session_factory,
    database_url: str,
    proxy: FreezableProxy,
    monkeypatch,
) -> None:
    monkeypatch.setattr(db, "REPLY_TIMEOUT_SECONDS", 1)
    monkeypatch.setattr(db, "CONNECT_TIMEOUT_SECONDS", 2)  # the shortest that psycopg accepts
    url = make_url(database_url).set(host="127.0.0.1", port=proxy.port)
    behind_proxy = _with_database(settings, url.render_as_string(hide_password=False))
    headers = bearer(tokens("u1"))

    def timed_get(path: str) -> tuple[int, dict, float]:
        started = time.monotonic()
        response = client.get(path, headers=headers)
        return response.status_code, response.json(), time.monotonic() - started

    with TestClient(create_app(behind_proxy, token_validator=validator)) as client:
        assert client.get("/v1/me", headers=headers).status_code == 200  # warms the pool
        proxy.freeze()
        # A frozen database must not hang the test run when the bounds are missing.
        watchdog = threading.Timer(15, proxy.close)
        watchdog.start()
        try:
            status, body, seconds = timed_get("/health/ready")
            assert (status, body) == (503, {"status": "unavailable"})
            assert seconds < 3
            status, body, seconds = timed_get("/v1/me")
            assert (status, body) == (503, DATABASE_UNAVAILABLE)
            assert seconds < 6
        finally:
            watchdog.cancel()
            proxy.thaw()
        assert client.get("/v1/me", headers=headers).status_code == 200
        assert client.get("/health/ready").status_code == 200


def test_waiting_for_a_lock_is_bounded(
    settings: Settings, validator, tokens: TokenFactory, session_factory, engine, monkeypatch
) -> None:
    monkeypatch.setattr(db, "STATEMENT_TIMEOUT_SECONDS", 1)
    admin = add_user(session_factory, "admin")
    org_id = add_org(session_factory, "Acme")
    add_member(session_factory, org_id, admin, Role.admin)
    project_id = add_project(session_factory, org_id, "P")

    with (
        TestClient(create_app(settings, token_validator=validator)) as client,
        engine.connect() as blocker,
    ):
        blocker.execute(text("SELECT 1 FROM projects FOR UPDATE"))
        unlock = threading.Timer(4, blocker.rollback)
        unlock.start()
        try:
            response = client.patch(
                f"/v1/organizations/{org_id}/projects/{project_id}",
                json={"name": "Renamed"},
                headers=bearer(tokens.for_person(admin)),
            )
        finally:
            unlock.cancel()
    assert response.status_code == 503
    assert response.json() == DATABASE_UNAVAILABLE


def test_failed_statements_do_not_quote_their_values(engine) -> None:
    with engine.connect() as connection, pytest.raises(DBAPIError) as error:
        connection.execute(text("SELECT CAST(:name AS text), 1 / 0"), {"name": "confidential"})
    assert "confidential" not in str(error.value)


@pytest.mark.parametrize("bad", ["\\u0000", "\\ud800"])
@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/projects", '{"name": "A%s"}'),
        ("POST", "/projects", '{"name": "A", "description": "%s"}'),
        ("POST", "/projects", '{"name": "A", "status": "%s"}'),
        ("POST", "/projects", '{"name": "A", "%s": 1}'),
        ("PATCH", "/projects/{project_id}", '{"name": "A%s"}'),
        ("PATCH", "/projects/{project_id}", '{"description": "%s"}'),
        ("POST", "/invitations", '{"email": "a%s@example.org"}'),
        ("POST", "/invitations", '{"email": "a@example.org", "role": "%s"}'),
        ("ACCEPT", "", '{"code": "%s"}'),
    ],
)
def test_text_that_postgresql_cannot_store_is_422(
    client: TestClient, tokens: TokenFactory, session_factory, method, path, body, bad
) -> None:
    admin = add_user(session_factory, "admin")
    org_id = add_org(session_factory, "Acme")
    add_member(session_factory, org_id, admin, Role.admin)
    project_id = add_project(session_factory, org_id, "P")
    url = f"/v1/organizations/{org_id}" + path.format(project_id=project_id)
    if method == "ACCEPT":
        method, url = "POST", "/v1/invitations/accept"

    response = client.request(
        method,
        url,
        content=body % bad,
        headers={**bearer(tokens.for_person(admin)), "Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"][0] == "body"


@pytest.mark.parametrize(
    ("content_type", "body"),
    [("application/json", b'{"name": NaN}'), ("application/octet-stream", b"\xff\xfe")],
)
def test_validation_error_can_always_be_rendered(
    client: TestClient, tokens: TokenFactory, content_type: str, body: bytes
) -> None:
    response = client.post(
        "/v1/invitations/accept",
        content=body,
        headers={**bearer(tokens("u1")), "Content-Type": content_type},
    )
    assert response.status_code == 422
    assert response.json()["detail"]


def test_token_claims_that_postgresql_cannot_store(
    client: TestClient, tokens: TokenFactory
) -> None:
    subject = client.get("/v1/me", headers=bearer(tokens("u\x001")))
    assert (subject.status_code, subject.json()["code"]) == (401, "invalid_token")
    email = client.get("/v1/me", headers=bearer(tokens("u1", email="a\ud800@example.org")))
    assert (email.status_code, email.json()["email"]) == (200, None)
