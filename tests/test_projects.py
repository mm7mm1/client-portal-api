import uuid
from datetime import date

import pytest
from fastapi.testclient import TestClient

from client_portal.models import Role
from tests.factories import (
    TokenFactory,
    add_member,
    add_org,
    add_project,
    add_user,
    bearer,
    load_project,
)


@pytest.fixture
def world(session_factory):
    """Org A: ann admin, val viewer. Org B: ann viewer. Org C: nobody of ours.
    The outsider belongs to no organization."""
    ann, val, outsider, owner_c = (
        add_user(session_factory, name) for name in ("ann", "val", "outsider", "owner-c")
    )
    org_a, org_b, org_c = (add_org(session_factory, name) for name in ("A", "B", "C"))
    add_member(session_factory, org_a, ann, Role.admin)
    add_member(session_factory, org_a, val, Role.viewer)
    add_member(session_factory, org_b, ann, Role.viewer)
    add_member(session_factory, org_c, owner_c, Role.admin)
    return {
        "ann": ann,
        "val": val,
        "outsider": outsider,
        "a": org_a,
        "b": org_b,
        "c": org_c,
        "project_a": add_project(session_factory, org_a, "A1", due_date=date(2027, 1, 10)),
        "project_b": add_project(session_factory, org_b, "B1"),
        "project_c": add_project(session_factory, org_c, "C1"),
    }


def _url(org_id, project_id=None) -> str:
    base = f"/v1/organizations/{org_id}/projects"
    return f"{base}/{project_id}" if project_id else base


def test_admin_creates_project(client: TestClient, tokens: TokenFactory, world) -> None:
    response = client.post(
        _url(world["a"]),
        json={"name": "  Brand refresh  ", "status": "in_progress", "due_date": "2027-02-01"},
        headers=bearer(tokens.for_person(world["ann"])),
    )
    assert response.status_code == 201
    body = response.json()
    assert body["org_id"] == str(world["a"])
    assert body["name"] == "Brand refresh"
    assert body["status"] == "in_progress"
    assert body["due_date"] == "2027-02-01"
    assert body["description"] is None
    assert response.headers["location"] == _url(world["a"], body["id"])


def test_admin_updates_project(
    client: TestClient, tokens: TokenFactory, world, session_factory
) -> None:
    before = load_project(session_factory, world["project_a"])
    response = client.patch(
        _url(world["a"], world["project_a"]),
        json={"status": "completed", "description": "Shipped"},
        headers=bearer(tokens.for_person(world["ann"])),
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["description"] == "Shipped"
    assert body["name"] == "A1"
    assert body["due_date"] == "2027-01-10"
    after = load_project(session_factory, world["project_a"])
    assert after.updated_at > before.updated_at
    assert after.created_at == before.created_at


def test_viewer_reads_list_and_project(client: TestClient, tokens: TokenFactory, world) -> None:
    headers = bearer(tokens.for_person(world["val"]))
    listing = client.get(_url(world["a"]), headers=headers)
    assert listing.status_code == 200
    assert [p["id"] for p in listing.json()["items"]] == [str(world["project_a"])]
    single = client.get(_url(world["a"], world["project_a"]), headers=headers)
    assert single.status_code == 200
    assert single.json()["name"] == "A1"


def test_viewer_cannot_write(
    client: TestClient, tokens: TokenFactory, world, session_factory
) -> None:
    headers = bearer(tokens.for_person(world["val"]))
    created = client.post(_url(world["a"]), json={"name": "Nope"}, headers=headers)
    updated = client.patch(
        _url(world["a"], world["project_a"]), json={"name": "Hacked"}, headers=headers
    )
    assert created.status_code == updated.status_code == 403
    assert created.json()["code"] == "forbidden"
    assert load_project(session_factory, world["project_a"]).name == "A1"


def test_same_user_has_different_roles_per_organization(
    client: TestClient, tokens: TokenFactory, world
) -> None:
    headers = bearer(tokens.for_person(world["ann"]))
    me = client.get("/v1/me", headers=headers).json()
    roles = {m["org_id"]: m["role"] for m in me["memberships"]}
    assert roles == {str(world["a"]): "admin", str(world["b"]): "viewer"}

    in_a = client.patch(_url(world["a"], world["project_a"]), json={"name": "A1*"}, headers=headers)
    read_b = client.get(_url(world["b"], world["project_b"]), headers=headers)
    write_b = client.patch(
        _url(world["b"], world["project_b"]), json={"name": "B1*"}, headers=headers
    )
    read_c = client.get(_url(world["c"], world["project_c"]), headers=headers)
    assert (in_a.status_code, read_b.status_code, write_b.status_code, read_c.status_code) == (
        200,
        200,
        403,
        404,
    )


def test_organization_list_only_shows_own_memberships(
    client: TestClient, tokens: TokenFactory, world
) -> None:
    items = client.get("/v1/organizations", headers=bearer(tokens.for_person(world["ann"]))).json()
    assert {(o["id"], o["role"]) for o in items["items"]} == {
        (str(world["a"]), "admin"),
        (str(world["b"]), "viewer"),
    }
    outsider = client.get("/v1/organizations", headers=bearer(tokens.for_person(world["outsider"])))
    assert outsider.json() == {"items": []}


@pytest.mark.parametrize("org_key", ["c", "missing"])
def test_foreign_or_missing_organization_is_404(
    client: TestClient, tokens: TokenFactory, world, org_key: str
) -> None:
    org_id = world.get(org_key, uuid.uuid4())
    headers = bearer(tokens.for_person(world["ann"]))
    responses = [
        client.get(_url(org_id), headers=headers),
        client.post(_url(org_id), json={"name": "X"}, headers=headers),
        client.get(_url(org_id, world["project_c"]), headers=headers),
        client.patch(_url(org_id, world["project_c"]), json={"name": "X"}, headers=headers),
        client.post(
            f"/v1/organizations/{org_id}/invitations",
            json={"email": "x@example.org"},
            headers=headers,
        ),
        client.delete(f"/v1/organizations/{org_id}/invitations/{uuid.uuid4()}", headers=headers),
    ]
    assert [r.status_code for r in responses] == [404] * 6
    assert {r.json()["message"] for r in responses} == {"Organization not found"}


@pytest.mark.parametrize("org_key", ["a", "b"])
def test_foreign_project_paired_with_accessible_org_is_404(
    client: TestClient, tokens: TokenFactory, world, session_factory, org_key: str
) -> None:
    """Org A (admin) and B (viewer) are accessible; project C1 belongs to org C."""
    headers = bearer(tokens.for_person(world["ann"]))
    url = _url(world[org_key], world["project_c"])
    read = client.get(url, headers=headers)
    assert read.status_code == 404
    assert read.json() == {"code": "not_found", "message": "Project not found"}

    write = client.patch(url, json={"name": "Taken over"}, headers=headers)
    assert write.status_code == (404 if org_key == "a" else 403)
    assert load_project(session_factory, world["project_c"]).name == "C1"


def test_unknown_project_in_own_org_is_404(client: TestClient, tokens: TokenFactory, world) -> None:
    response = client.get(
        _url(world["a"], uuid.uuid4()), headers=bearer(tokens.for_person(world["ann"]))
    )
    assert response.status_code == 404


@pytest.mark.parametrize("method", ["post", "patch"])
def test_org_id_in_body_is_rejected(
    client: TestClient, tokens: TokenFactory, world, session_factory, method: str
) -> None:
    headers = bearer(tokens.for_person(world["ann"]))
    if method == "post":
        response = client.post(
            _url(world["a"]), json={"name": "X", "org_id": str(world["c"])}, headers=headers
        )
    else:
        response = client.patch(
            _url(world["a"], world["project_a"]),
            json={"org_id": str(world["c"])},
            headers=headers,
        )
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "org_id"]
    assert load_project(session_factory, world["project_a"]).org_id == world["a"]


def test_patch_distinguishes_omitted_and_null_due_date(
    client: TestClient, tokens: TokenFactory, world
) -> None:
    headers = bearer(tokens.for_person(world["ann"]))
    url = _url(world["a"], world["project_a"])
    omitted = client.patch(url, json={"name": "Renamed"}, headers=headers)
    assert omitted.json()["due_date"] == "2027-01-10"
    cleared = client.patch(url, json={"due_date": None}, headers=headers)
    assert cleared.json()["due_date"] is None
    assert cleared.json()["name"] == "Renamed"


@pytest.mark.parametrize(
    "body",
    [{}, {"name": None}, {"status": None}, {"name": "   "}, {"status": "archived"}],
)
def test_patch_validation(client: TestClient, tokens: TokenFactory, world, body) -> None:
    response = client.patch(
        _url(world["a"], world["project_a"]),
        json=body,
        headers=bearer(tokens.for_person(world["ann"])),
    )
    assert response.status_code == 422


def test_pagination_is_stable_and_bounded(
    client: TestClient, tokens: TokenFactory, world, session_factory
) -> None:
    for index in range(5):
        add_project(
            session_factory, world["a"], f"P{index}", status="completed" if index % 2 else "planned"
        )
    headers = bearer(tokens.for_person(world["ann"]))

    pages = [
        client.get(_url(world["a"]), params={"limit": 2, "offset": offset}, headers=headers).json()
        for offset in (0, 2, 4)
    ]
    names = [p["name"] for page in pages for p in page["items"]]
    assert names == ["A1", "P0", "P1", "P2", "P3", "P4"]
    assert {page["total"] for page in pages} == {6}
    assert pages[1]["limit"] == 2
    assert pages[1]["offset"] == 2

    completed = client.get(_url(world["a"]), params={"status": "completed"}, headers=headers)
    assert [p["name"] for p in completed.json()["items"]] == ["P1", "P3"]
    assert completed.json()["total"] == 2

    for params in ({"limit": 0}, {"limit": 101}, {"offset": -1}, {"offset": 10_001}):
        assert client.get(_url(world["a"]), params=params, headers=headers).status_code == 422
    assert (
        client.get(_url(world["a"]), params={"status": "archived"}, headers=headers).status_code
        == 422
    )
