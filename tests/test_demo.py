"""The seeded demo: one access token, three organizations, three outcomes."""

import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from client_portal.models import Membership, Organization, Project, User
from client_portal.seed import (
    DEMO_USERS,
    INVITEE_USERNAMES,
    organization_id,
    project_id,
    seed_demo,
)
from tests.factories import TEST_ISSUER, TokenFactory, bearer

REALM = Path(__file__).resolve().parent.parent / "keycloak" / "realm-client-portal.json"


def _counts(session_factory) -> dict[str, int]:
    with session_factory() as session, session.begin():
        return {
            model.__tablename__: session.scalar(select(func.count()).select_from(model))
            for model in (Organization, User, Membership, Project)
        }


def test_seed_is_idempotent_and_keeps_later_edits(session_factory) -> None:
    first = seed_demo(session_factory, issuer=TEST_ISSUER)
    assert (first.organizations, first.users, first.memberships, first.projects) == (3, 3, 4, 6)
    counts = _counts(session_factory)

    online_ordering = project_id("aurora", "Online ordering")
    with session_factory() as session, session.begin():
        session.get(Project, online_ordering).name = "Edited by an admin"

    second = seed_demo(session_factory, issuer=TEST_ISSUER)
    assert (second.organizations, second.users, second.memberships, second.projects) == (0,) * 4
    assert _counts(session_factory) == counts
    with session_factory() as session, session.begin():
        assert session.get(Project, online_ordering).name == "Edited by an admin"


def test_seed_reuses_users_who_logged_in_before_seeding(
    client: TestClient, tokens: TokenFactory, session_factory
) -> None:
    alice = DEMO_USERS["alice"]
    early = client.get("/v1/me", headers=bearer(tokens(alice.subject, email=alice.email))).json()
    seed_demo(session_factory, issuer=TEST_ISSUER)
    me = client.get("/v1/me", headers=bearer(tokens(alice.subject, email=alice.email))).json()
    assert me["id"] == early["id"]
    assert len(me["memberships"]) == 2


def test_seed_subjects_match_keycloak_realm() -> None:
    realm = json.loads(REALM.read_text())
    realm_users = {user["username"]: user for user in realm["users"]}
    for username, demo_user in DEMO_USERS.items():
        assert realm_users[username]["id"] == demo_user.subject
        assert realm_users[username]["email"] == demo_user.email
    assert set(realm_users) == {*DEMO_USERS, *INVITEE_USERNAMES}
    assert realm_users["erin"]["emailVerified"] is False


def test_one_token_admin_in_a_viewer_in_b_not_found_in_c(
    client: TestClient, tokens: TokenFactory, session_factory
) -> None:
    seed_demo(session_factory, issuer=TEST_ISSUER)
    alice = DEMO_USERS["alice"]
    headers = bearer(tokens(alice.subject, email=alice.email))
    aurora, borealis, cirrus = (organization_id(k) for k in ("aurora", "borealis", "cirrus"))

    updated = client.patch(
        f"/v1/organizations/{aurora}/projects/{project_id('aurora', 'Online ordering')}",
        json={"status": "completed"},
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "completed"

    catalogue = project_id("borealis", "Spring catalogue")
    read = client.get(f"/v1/organizations/{borealis}/projects/{catalogue}", headers=headers)
    assert read.status_code == 200
    assert read.json()["name"] == "Spring catalogue"
    denied = client.patch(
        f"/v1/organizations/{borealis}/projects/{catalogue}",
        json={"status": "completed"},
        headers=headers,
    )
    assert denied.status_code == 403

    portal = project_id("cirrus", "Quarterly report portal")
    hidden = client.get(f"/v1/organizations/{cirrus}/projects/{portal}", headers=headers)
    assert hidden.status_code == 404
