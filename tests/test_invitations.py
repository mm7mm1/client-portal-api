import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text, update

from client_portal.errors import InvitationAlreadyUsedError
from client_portal.models import Invitation, Membership, Role
from client_portal.services import invitations
from client_portal.services.invitations import hash_code
from tests.factories import TokenFactory, add_member, add_org, add_user, bearer


@pytest.fixture
def org(session_factory):
    admin = add_user(session_factory, "admin")
    viewer = add_user(session_factory, "viewer")
    org_id = add_org(session_factory, "Acme")
    add_member(session_factory, org_id, admin, Role.admin)
    add_member(session_factory, org_id, viewer, Role.viewer)
    return {"id": org_id, "admin": admin, "viewer": viewer}


def _invite(client: TestClient, tokens: TokenFactory, org, email: str, role: str = "viewer"):
    return client.post(
        f"/v1/organizations/{org['id']}/invitations",
        json={"email": email, "role": role},
        headers=bearer(tokens.for_person(org["admin"])),
    )


def _accept(client: TestClient, token: str, code: str):
    return client.post("/v1/invitations/accept", json={"code": code}, headers=bearer(token))


def _membership_role(session_factory, org_id, user_id) -> str | None:
    with session_factory() as session, session.begin():
        return session.scalar(
            select(Membership.role).where(
                Membership.org_id == org_id, Membership.user_id == user_id
            )
        )


def test_admin_issues_invitation_once_without_storing_the_code(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    response = _invite(client, tokens, org, "New.Hire@Example.ORG", role="admin")

    assert response.status_code == 201
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert body["email"] == "new.hire@example.org"
    assert body["role"] == "admin"
    expires_at = datetime.fromisoformat(body["expires_at"])
    assert abs(expires_at - (datetime.now(UTC) + timedelta(hours=48))) < timedelta(minutes=1)

    with session_factory() as session, session.begin():
        stored = session.scalars(select(Invitation)).one()
        row_text = session.execute(text("SELECT row_to_json(i)::text FROM invitations i")).scalar()
    assert stored.token_hash == hash_code(body["code"])
    assert body["code"] not in row_text


def test_codes_are_random_and_unique(client: TestClient, tokens: TokenFactory, org) -> None:
    codes = {_invite(client, tokens, org, "x@example.org").json()["code"] for _ in range(5)}
    assert len(codes) == 5
    assert all(len(code) >= 43 for code in codes)


def test_viewer_cannot_invite(client: TestClient, tokens: TokenFactory, org) -> None:
    response = client.post(
        f"/v1/organizations/{org['id']}/invitations",
        json={"email": "x@example.org"},
        headers=bearer(tokens.for_person(org["viewer"])),
    )
    assert response.status_code == 403


def test_invitation_rejects_org_id_and_bad_email(
    client: TestClient, tokens: TokenFactory, org
) -> None:
    headers = bearer(tokens.for_person(org["admin"]))
    url = f"/v1/organizations/{org['id']}/invitations"
    assert (
        client.post(url, json={"email": "x@example.org", "org_id": str(org["id"])}, headers=headers)
    ).status_code == 422
    assert client.post(url, json={"email": "not-an-email"}, headers=headers).status_code == 422


def test_accept_creates_membership_with_invited_role(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    code = _invite(client, tokens, org, "Dana@Example.org", role="viewer").json()["code"]
    token = tokens("dana-sub", email="DANA@example.ORG")

    response = _accept(client, token, code)

    assert response.status_code == 200
    assert response.json() == {"org_id": str(org["id"]), "role": "viewer", "already_member": False}
    orgs = client.get("/v1/organizations", headers=bearer(token)).json()["items"]
    assert [(o["id"], o["role"]) for o in orgs] == [(str(org["id"]), "viewer")]
    with session_factory() as session, session.begin():
        assert session.scalars(select(Invitation)).one().accepted_at is not None


def test_existing_member_keeps_their_role(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    code = _invite(client, tokens, org, org["admin"].email, role="viewer").json()["code"]
    response = _accept(client, tokens.for_person(org["admin"]), code)
    assert response.status_code == 200
    assert response.json()["already_member"] is True
    assert response.json()["role"] == "admin"
    assert _membership_role(session_factory, org["id"], org["admin"].id) == "admin"


def test_expired_invitation_is_410(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    code = _invite(client, tokens, org, "late@example.org").json()["code"]
    with session_factory() as session, session.begin():
        session.execute(update(Invitation).values(expires_at=datetime.now(UTC) - timedelta(1)))

    response = _accept(client, tokens("late-sub", email="late@example.org"), code)
    assert response.status_code == 410
    assert response.json()["code"] == "invitation_expired"


def test_email_mismatch_is_403(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    code = _invite(client, tokens, org, "intended@example.org").json()["code"]
    response = _accept(client, tokens("thief", email="someone.else@example.org"), code)
    assert response.status_code == 403
    assert response.json()["code"] == "email_mismatch"
    with session_factory() as session, session.begin():
        assert session.scalars(select(Invitation)).one().accepted_at is None


@pytest.mark.parametrize("claims", [{"email_verified": False}, {"email": None}])
def test_unverified_or_missing_email_is_403(
    client: TestClient, tokens: TokenFactory, org, claims
) -> None:
    code = _invite(client, tokens, org, "erin@example.org").json()["code"]
    kwargs = {"email": "erin@example.org", **claims}
    response = _accept(client, tokens("erin-sub", **kwargs), code)
    assert response.status_code == 403
    assert response.json()["code"] == "email_not_verified"


def test_stored_email_does_not_stand_in_for_a_missing_token_email(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    code = _invite(client, tokens, org, "victim@example.org", role="admin").json()["code"]
    unverified = tokens("mallory", email="victim@example.org", email_verified=False)
    assert _accept(client, unverified, code).json()["code"] == "email_not_verified"

    without_email = tokens("mallory", email_verified=True)
    me = client.get("/v1/me", headers=bearer(without_email)).json()
    assert me["email"] is None
    response = _accept(client, without_email, code)
    assert response.status_code == 403
    assert response.json()["code"] == "email_not_verified"


def test_repeated_acceptance_is_409(client: TestClient, tokens: TokenFactory, org) -> None:
    code = _invite(client, tokens, org, "twice@example.org").json()["code"]
    token = tokens("twice-sub", email="twice@example.org")
    assert _accept(client, token, code).status_code == 200
    second = _accept(client, token, code)
    assert second.status_code == 409
    assert second.json()["code"] == "invitation_already_used"


def test_unknown_code_is_404(client: TestClient, tokens: TokenFactory, org) -> None:
    response = _accept(client, tokens("u", email="u@example.org"), "no-such-code")
    assert response.status_code == 404
    assert response.json()["code"] == "invitation_invalid"


def test_accept_requires_authentication(client: TestClient) -> None:
    assert client.post("/v1/invitations/accept", json={"code": "x"}).status_code == 401


def test_concurrent_acceptance_has_exactly_one_winner(
    client: TestClient, tokens: TokenFactory, org, session_factory, engine
) -> None:
    """Hold the invitation row lock, start two acceptances so both queue on it, then
    release. Without SELECT ... FOR UPDATE both would read accepted_at IS NULL and win."""
    code = _invite(client, tokens, org, "race@example.org").json()["code"]
    racer = add_user(session_factory, "race")
    outcomes: list[str] = []

    def attempt() -> None:
        with session_factory() as session:
            try:
                invitations.accept_invitation(
                    session, user_id=racer.id, email="race@example.org",
                    email_verified=True, code=code,
                )  # fmt: skip
                outcomes.append("accepted")
            except InvitationAlreadyUsedError:
                outcomes.append("already_used")

    with engine.connect() as blocker:
        blocker.execute(
            text("SELECT 1 FROM invitations WHERE token_hash = :h FOR UPDATE"),
            {"h": hash_code(code)},
        )
        threads = [threading.Thread(target=attempt) for _ in range(2)]
        for thread in threads:
            thread.start()
        _wait_for_lock_waiters(engine, expected=2)
        blocker.rollback()
    for thread in threads:
        thread.join(timeout=10)

    assert sorted(outcomes) == ["accepted", "already_used"]
    with session_factory() as session, session.begin():
        assert session.scalar(
            select(func.count()).select_from(Membership).where(Membership.user_id == racer.id)
        ) == 1  # fmt: skip


def _wait_for_lock_waiters(engine, expected: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    query = text(
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE datname = current_database() AND wait_event_type = 'Lock'"
    )
    while time.monotonic() < deadline:
        with engine.connect() as connection:
            if connection.scalar(query) >= expected:
                return
        time.sleep(0.05)
    raise AssertionError(f"expected {expected} transactions waiting on the row lock")
