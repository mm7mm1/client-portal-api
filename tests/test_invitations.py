import threading
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, func, select, text, update

from client_portal.errors import DomainError, InvitationAlreadyUsedError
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


def _revoke(client: TestClient, token: str, org_id, invitation_id):
    return client.delete(
        f"/v1/organizations/{org_id}/invitations/{invitation_id}", headers=bearer(token)
    )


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


def test_revoked_invitation_is_410_and_revoking_is_idempotent(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    issued = _invite(client, tokens, org, "oops@example.org", role="admin").json()
    admin = tokens.for_person(org["admin"])

    first = _revoke(client, admin, org["id"], issued["id"])
    assert (first.status_code, first.content) == (204, b"")
    with session_factory() as session, session.begin():
        revoked_at = session.scalars(select(Invitation.revoked_at)).one()
    assert _revoke(client, admin, org["id"], issued["id"]).status_code == 204
    with session_factory() as session, session.begin():
        assert session.scalars(select(Invitation.revoked_at)).one() == revoked_at

    response = _accept(client, tokens("oops-sub", email="oops@example.org"), issued["code"])
    assert response.status_code == 410
    assert response.json()["code"] == "invitation_revoked"


def test_accepted_invitation_cannot_be_revoked(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    issued = _invite(client, tokens, org, "dana@example.org").json()
    assert _accept(client, tokens("d", email="dana@example.org"), issued["code"]).is_success
    response = _revoke(client, tokens.for_person(org["admin"]), org["id"], issued["id"])
    assert response.status_code == 409
    assert response.json()["code"] == "invitation_already_used"
    with session_factory() as session, session.begin():
        assert session.scalars(select(Invitation)).one().revoked_at is None


def test_only_admins_of_the_same_organization_can_revoke(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    issued = _invite(client, tokens, org, "x@example.org").json()
    stranger = add_user(session_factory, "stranger")
    other_org = add_org(session_factory, "Other")
    add_member(session_factory, other_org, stranger, Role.admin)
    admin, foreign_admin = tokens.for_person(org["admin"]), tokens.for_person(stranger)

    viewer = _revoke(client, tokens.for_person(org["viewer"]), org["id"], issued["id"])
    assert (viewer.status_code, viewer.json()["code"]) == (403, "forbidden")
    foreign = _revoke(client, foreign_admin, org["id"], issued["id"])
    assert foreign.json() == {"code": "not_found", "message": "Organization not found"}
    paired = _revoke(client, foreign_admin, other_org, issued["id"])
    missing = _revoke(client, admin, org["id"], uuid.uuid4())
    assert foreign.status_code == paired.status_code == missing.status_code == 404
    assert paired.json() == missing.json()
    assert missing.json() == {"code": "not_found", "message": "Invitation not found"}

    assert _accept(client, tokens("x", email="x@example.org"), issued["code"]).status_code == 200


def test_new_invitation_replaces_earlier_ones_of_the_same_address(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    mistaken = _invite(client, tokens, org, "dana@example.org", role="admin").json()["code"]
    unrelated = _invite(client, tokens, org, "other@example.org").json()["code"]
    corrected = _invite(client, tokens, org, "Dana@Example.org", role="viewer").json()["code"]

    dana = tokens("dana-sub", email="dana@example.org")
    rejected = _accept(client, dana, mistaken)
    assert (rejected.status_code, rejected.json()["code"]) == (410, "invitation_revoked")
    assert _accept(client, dana, corrected).json()["role"] == "viewer"
    assert _accept(client, tokens("o", email="other@example.org"), unrelated).is_success


def test_new_invitation_leaves_other_organizations_and_accepted_ones_alone(
    client: TestClient, tokens: TokenFactory, org, session_factory
) -> None:
    other = {**org, "id": add_org(session_factory, "Other")}
    add_member(session_factory, other["id"], org["admin"], Role.admin)
    dana = tokens("dana-sub", email="dana@example.org")
    accepted = _invite(client, tokens, org, "dana@example.org").json()["code"]
    assert _accept(client, dana, accepted).status_code == 200
    elsewhere = _invite(client, tokens, other, "dana@example.org").json()["code"]

    _invite(client, tokens, org, "dana@example.org")

    assert _accept(client, dana, accepted).json()["code"] == "invitation_already_used"
    assert _accept(client, dana, elsewhere).status_code == 200


@pytest.mark.parametrize("change", ["removed", "demoted"])
def test_invitation_dies_with_the_inviters_admin_role(
    client: TestClient, tokens: TokenFactory, org, session_factory, change: str
) -> None:
    code = _invite(client, tokens, org, "second.account@example.org", role="admin").json()["code"]
    inviter = (Membership.org_id == org["id"], Membership.user_id == org["admin"].id)
    with session_factory() as session, session.begin():
        if change == "removed":
            session.execute(delete(Membership).where(*inviter))
        else:
            session.execute(update(Membership).where(*inviter).values(role="viewer"))

    token = tokens("second-sub", email="second.account@example.org")
    response = _accept(client, token, code)
    assert response.status_code == 410
    assert response.json()["code"] == "invitation_revoked"
    assert client.get("/v1/organizations", headers=bearer(token)).json() == {"items": []}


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


def _run_while_locked(
    engine, lock: str, params: dict, operations: list[Callable[[], object]]
) -> list[str]:
    """Run `lock` in an open transaction, start the operations so that each queues on it,
    then commit. Returns what each operation ended with, in the order of `operations`."""
    outcomes = ["did not finish"] * len(operations)

    def run(index: int, operation: Callable[[], object]) -> None:
        try:
            operation()
            outcomes[index] = "ok"
        except DomainError as exc:
            outcomes[index] = exc.code
        except Exception as exc:
            outcomes[index] = repr(exc)

    threads = [threading.Thread(target=run, args=item) for item in enumerate(operations)]
    with engine.connect() as blocker:
        blocker.execute(text(lock), params)
        for thread in threads:
            thread.start()
        _wait_for_lock_waiters(engine, expected=len(threads))
        blocker.commit()
    for thread in threads:
        thread.join(timeout=10)
    return outcomes


def test_acceptance_racing_a_revocation_or_a_new_invitation_has_one_outcome(
    client: TestClient, tokens: TokenFactory, org, session_factory, engine
) -> None:
    racer = add_user(session_factory, "race")
    admin_id = org["admin"].id

    def accept(code: str) -> None:
        with session_factory() as session:
            invitations.accept_invitation(
                session, user_id=racer.id, email=racer.email, email_verified=True, code=code
            )

    def revoke(invitation_id: uuid.UUID) -> None:
        with session_factory() as session:
            invitations.revoke_invitation(
                session, user_id=admin_id, org_id=org["id"], invitation_id=invitation_id
            )

    def invite_again() -> None:
        with session_factory() as session:
            invitations.create_invitation(
                session, user_id=admin_id, org_id=org["id"], email=racer.email, role=Role.viewer
            )

    for rival in ("revoke", "invite_again") * 3:
        issued = _invite(client, tokens, org, racer.email, role="admin").json()
        against = (lambda i=issued: revoke(i["id"])) if rival == "revoke" else invite_again
        accepted, other = _run_while_locked(
            engine,
            "SELECT 1 FROM invitations WHERE id = :id FOR UPDATE",
            {"id": issued["id"]},
            [lambda i=issued: accept(i["code"]), against],
        )
        role = _membership_role(session_factory, org["id"], racer.id)
        if accepted == "ok":
            assert role == "admin"
            assert other == ("invitation_already_used" if rival == "revoke" else "ok")
        else:
            assert (accepted, other, role) == ("invitation_revoked", "ok", None)
        with session_factory() as session, session.begin():
            session.execute(delete(Membership).where(Membership.user_id == racer.id))


def test_parallel_invitations_to_one_address_leave_one_valid(org, session_factory, engine) -> None:
    def invite() -> None:
        with session_factory() as session:
            invitations.create_invitation(
                session, user_id=org["admin"].id, org_id=org["id"],
                email="dana@example.org", role=Role.viewer,
            )  # fmt: skip

    outcomes = _run_while_locked(
        engine,
        "SELECT 1 FROM organizations WHERE id = :id FOR UPDATE",
        {"id": org["id"]},
        [invite] * 3,
    )
    assert outcomes == ["ok"] * 3
    with session_factory() as session, session.begin():
        revoked = session.scalars(select(Invitation.revoked_at)).all()
    assert len(revoked) == 3
    assert revoked.count(None) == 1


def test_acceptance_waits_for_a_running_removal_of_the_inviter(
    client: TestClient, tokens: TokenFactory, org, session_factory, engine
) -> None:
    code = _invite(client, tokens, org, "late@example.org", role="admin").json()["code"]
    late = add_user(session_factory, "late")

    def accept() -> None:
        with session_factory() as session:
            invitations.accept_invitation(
                session, user_id=late.id, email=late.email, email_verified=True, code=code
            )

    outcomes = _run_while_locked(
        engine,
        "DELETE FROM memberships WHERE org_id = :org_id AND user_id = :user_id",
        {"org_id": org["id"], "user_id": org["admin"].id},
        [accept],
    )
    assert outcomes == ["invitation_revoked"]
    assert _membership_role(session_factory, org["id"], late.id) is None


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
