"""End-to-end smoke test against the running Docker Compose stack.

Logs in through Keycloak's real login form with Authorization Code + PKCE, exactly like
Swagger UI does, then exercises the API with the resulting access tokens.

    E2E_API_URL=http://localhost:8000 \
    E2E_OIDC_ISSUER=http://localhost:8080/realms/client-portal \
    pytest -m e2e tests/e2e
"""

import base64
import hashlib
import html
import http.cookiejar
import os
import re
import secrets
from urllib.parse import parse_qs, urlsplit

import httpx2 as httpx
import pytest

API_URL = os.environ.get("E2E_API_URL", "").rstrip("/")
ISSUER = os.environ.get("E2E_OIDC_ISSUER", "http://localhost:8080/realms/client-portal")
CLIENT_ID = os.environ.get("E2E_CLIENT_ID", "client-portal-swagger")
PASSWORD = os.environ.get("E2E_DEMO_PASSWORD", "demo-password")

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.skipif(not API_URL, reason="E2E_API_URL is not set; start the Compose stack"),
]


class _BrowserCookiePolicy(http.cookiejar.DefaultCookiePolicy):
    """Keycloak marks its login-session cookies Secure even over plain HTTP. Browsers treat
    http://localhost as a secure context and still send them; http.cookiejar does not."""

    def return_ok_secure(self, cookie, request) -> bool:
        if urlsplit(request.get_full_url()).hostname in ("localhost", "127.0.0.1"):
            return True
        return super().return_ok_secure(cookie, request)


def login(username: str) -> str:
    """Authorization Code + PKCE (S256) through the Keycloak login page; returns the
    access token. No password grant: the public client does not allow it."""
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    state = secrets.token_urlsafe(16)
    redirect_uri = f"{API_URL}/docs/oauth2-redirect"

    with httpx.Client(timeout=15, follow_redirects=False) as browser:
        browser.cookies.jar.set_policy(_BrowserCookiePolicy())
        page = browser.get(
            f"{ISSUER}/protocol/openid-connect/auth",
            params={
                "client_id": CLIENT_ID,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": "openid",
                "state": state,
                "code_challenge": challenge.decode(),
                "code_challenge_method": "S256",
            },
        )
        assert page.status_code == 200, page.text[:500]
        form = re.search(r'<form[^>]*\bid="kc-form-login"[^>]*>', page.text)
        assert form, "Keycloak login form not found"
        action = html.unescape(re.search(r'\baction="([^"]+)"', form.group(0)).group(1))

        submitted = browser.post(action, data={"username": username, "password": PASSWORD})
        assert submitted.status_code in (302, 303), submitted.text[:500]
        location = submitted.headers["location"]
        assert location.startswith(redirect_uri)
        query = parse_qs(urlsplit(location).query)
        assert query["state"] == [state]

        tokens = browser.post(
            f"{ISSUER}/protocol/openid-connect/token",
            data={
                "grant_type": "authorization_code",
                "client_id": CLIENT_ID,
                "code": query["code"][0],
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert tokens.status_code == 200, tokens.text
        return tokens.json()["access_token"]


@pytest.fixture(scope="module")
def api() -> httpx.Client:
    with httpx.Client(base_url=API_URL, timeout=15) as client:
        yield client


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_stack_is_ready(api: httpx.Client) -> None:
    assert api.get("/health/live").json() == {"status": "ok"}
    assert api.get("/health/ready").json() == {"status": "ok"}
    flow = api.get("/openapi.json").json()["components"]["securitySchemes"]["keycloak"]["flows"]
    assert flow["authorizationCode"]["authorizationUrl"] == f"{ISSUER}/protocol/openid-connect/auth"


def test_pkce_is_enforced_by_keycloak() -> None:
    response = httpx.get(
        f"{ISSUER}/protocol/openid-connect/auth",
        params={
            "client_id": CLIENT_ID,
            "redirect_uri": f"{API_URL}/docs/oauth2-redirect",
            "response_type": "code",
            "scope": "openid",
        },
        follow_redirects=False,
    )
    # Without a code_challenge Keycloak redirects back with an error instead of a login page.
    assert response.status_code == 302
    assert "error=invalid_request" in response.headers["location"]


def test_one_token_three_organizations(api: httpx.Client) -> None:
    token = login("alice")
    me = api.get("/v1/me", headers=auth(token))
    assert me.status_code == 200, me.text
    roles = {m["org_name"]: (m["org_id"], m["role"]) for m in me.json()["memberships"]}
    assert {name: role for name, (_, role) in roles.items()} == {
        "Aurora Bakery": "admin",
        "Borealis Outfitters": "viewer",
    }
    aurora_id, borealis_id = roles["Aurora Bakery"][0], roles["Borealis Outfitters"][0]

    aurora = api.get(f"/v1/organizations/{aurora_id}/projects", headers=auth(token)).json()
    first = aurora["items"][0]
    updated = api.patch(
        f"/v1/organizations/{aurora_id}/projects/{first['id']}",
        json={"status": "in_progress"},
        headers=auth(token),
    )
    assert updated.status_code == 200, updated.text

    borealis = api.get(f"/v1/organizations/{borealis_id}/projects", headers=auth(token)).json()
    project = borealis["items"][0]
    read = api.get(f"/v1/organizations/{borealis_id}/projects/{project['id']}", headers=auth(token))
    assert read.status_code == 200
    write = api.patch(
        f"/v1/organizations/{borealis_id}/projects/{project['id']}",
        json={"status": "completed"},
        headers=auth(token),
    )
    assert write.status_code == 403

    carol = login("carol")
    cirrus_id = api.get("/v1/organizations", headers=auth(carol)).json()["items"][0]["id"]
    hidden = api.get(f"/v1/organizations/{cirrus_id}/projects", headers=auth(token))
    assert hidden.status_code == 404


def test_invitation_flow_with_keycloak_identities(api: httpx.Client) -> None:
    alice = login("alice")
    aurora_id = next(
        o["id"]
        for o in api.get("/v1/organizations", headers=auth(alice)).json()["items"]
        if o["name"] == "Aurora Bakery"
    )

    unverified = api.post(
        f"/v1/organizations/{aurora_id}/invitations",
        json={"email": "erin@aurora.example"},
        headers=auth(alice),
    ).json()["code"]
    rejected = api.post(
        "/v1/invitations/accept", json={"code": unverified}, headers=auth(login("erin"))
    )
    assert rejected.status_code == 403
    assert rejected.json()["code"] == "email_not_verified"

    issued = api.post(
        f"/v1/organizations/{aurora_id}/invitations",
        json={"email": "Dana@Aurora.example", "role": "viewer"},
        headers=auth(alice),
    )
    assert issued.status_code == 201
    assert issued.headers["cache-control"] == "no-store"
    dana = login("dana")
    accepted = api.post(
        "/v1/invitations/accept", json={"code": issued.json()["code"]}, headers=auth(dana)
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["role"] == "viewer"
    again = api.post(
        "/v1/invitations/accept", json={"code": issued.json()["code"]}, headers=auth(dana)
    )
    assert again.status_code == 409


def test_requests_without_valid_tokens_are_rejected(api: httpx.Client) -> None:
    assert api.get("/v1/me").status_code == 401
    assert api.get("/v1/me", headers=auth("garbage")).status_code == 401
