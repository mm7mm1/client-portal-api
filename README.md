# Client Portal API

[![CI](https://github.com/mm7mm1/client-portal-api/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mm7mm1/client-portal-api/actions/workflows/ci.yml)

A multi-tenant backend for an agency's client portal. Customers sign in to see the status and
deadlines of projects in their organizations; organization admins create and update projects
and invite teammates. One person can belong to several organizations with a different role in
each.

**Keycloak handles identity. The application owns authorization.** Every organization-scoped
request reads the caller's membership and role from PostgreSQL, and every project lookup is
scoped by `org_id`.

Stack: Python 3.13, FastAPI, Pydantic, synchronous SQLAlchemy 2.1, Alembic, PostgreSQL 17,
Keycloak 26, pytest, Ruff, Docker Compose, GitHub Actions.

## Quick start

Requires Docker with Compose v2.

```bash
cp .env.example .env
docker compose up --build --detach --wait
docker compose run --rm api alembic upgrade head
docker compose run --rm api python -m client_portal.cli seed-demo
```

Then open Swagger UI at <http://localhost:8000/docs>.

Migrations never run on startup; `alembic upgrade head` is always an explicit step. The seed
command is idempotent: it inserts only missing rows and never overwrites changes made
through the API.

| Service | URL |
|---|---|
| API and Swagger UI | http://localhost:8000/docs |
| Keycloak (realm `client-portal`) | http://localhost:8080 |
| Keycloak admin console | http://localhost:8080/admin (credentials from `.env`) |

## Demo

All demo accounts use the password `demo-password`. They are fictional and exist only in the
local Keycloak realm ([keycloak/realm-client-portal.json](keycloak/realm-client-portal.json)).

| Login | Email | Aurora Bakery (A) | Borealis Outfitters (B) | Cirrus Analytics (C) |
|---|---|---|---|---|
| `alice` | alice@aurora.example | admin | viewer | not a member |
| `bob` | bob@borealis.example | | admin | |
| `carol` | carol@cirrus.example | | | admin |
| `dana` | dana@aurora.example (verified) | invite target | | |
| `erin` | erin@aurora.example (unverified) | invite target | | |

**Switching accounts.** Stay signed in as `alice` in a normal browser window and use a private
window for every other account; close it before the next one. **Logout** in Swagger UI only
drops the token in the page: Keycloak may still have a session cookie and sign the previous
person in again without asking.

### One token, three outcomes

1. In Swagger UI click **Authorize**, keep the prefilled client id `client-portal-swagger`,
   tick `openid` and sign in as `alice`. Swagger UI runs Authorization Code with PKCE (S256)
   and attaches the access token as `Authorization: Bearer ...`.
2. `GET /v1/me` shows alice's memberships: admin in Aurora Bakery, viewer in Borealis
   Outfitters. Copy both organization ids.
3. `GET /v1/organizations/{aurora_id}/projects`, pick a project, then
   `PATCH /v1/organizations/{aurora_id}/projects/{project_id}` with `{"status": "completed"}`
   returns **200**.
4. `GET /v1/organizations/{borealis_id}/projects`, pick a project there, then
   `GET /v1/organizations/{borealis_id}/projects/{project_id}` returns **200**; a `PATCH` on
   it returns **403**, because alice is only a viewer there.
5. In a private window sign in as `carol` and copy Cirrus Analytics' id from
   `GET /v1/organizations`. Back in alice's window, any request with that id returns
   **404**: organizations outside her scope are indistinguishable from missing ones.

### Invitations

1. As alice: `POST /v1/organizations/{aurora_id}/invitations` with
   `{"email": "dana@aurora.example", "role": "viewer"}`. The response contains the `code`
   once, with `Cache-Control: no-store`. Copy it from Swagger UI and share it out of band.
2. In a new private window sign in as `dana` and call `POST /v1/invitations/accept` with
   `{"code": "..."}`. Dana is now a viewer of Aurora Bakery.
3. Repeating the call returns **409**. The same call as `erin` (unverified email), in another
   new private window, returns **403** `email_not_verified`.

## API

| Method and path | Who | Notes |
|---|---|---|
| `GET /v1/me` | any signed-in user | user and memberships; creates the local user on first call |
| `GET /v1/organizations` | any signed-in user | the caller's organizations with roles |
| `GET /v1/organizations/{org_id}/projects` | viewer, admin | `limit` 1-100 (default 20), `offset` 0-10000, optional `status` |
| `POST /v1/organizations/{org_id}/projects` | admin | `201` with `Location` |
| `GET /v1/organizations/{org_id}/projects/{project_id}` | viewer, admin | |
| `PATCH /v1/organizations/{org_id}/projects/{project_id}` | admin | partial update |
| `POST /v1/organizations/{org_id}/invitations` | admin | code returned once, expires in 48 h; replaces earlier unaccepted invitations of the same address |
| `DELETE /v1/organizations/{org_id}/invitations/{invitation_id}` | admin | revokes; `204`, also when repeated; `409` once accepted |
| `POST /v1/invitations/accept` | signed-in user with verified, matching email | code in JSON body |
| `GET /health/live` | public | process is up; answers even when all worker threads are busy |
| `GET /health/ready` | public | `503` when PostgreSQL is unreachable or does not answer within 2 s |

Request, response and error schemas are documented in OpenAPI (`/openapi.json`).

- **Project lists** are ordered by `(created_at, id)` ascending, so a new project normally
  lands at the end. The response carries `items`, `total`, `limit` and `offset`. Pages are
  offsets, not a snapshot: when projects are created in parallel, one with an earlier
  `created_at` can be committed later and shift the rows after it. A client that is paging
  at that moment may see a row twice or miss one until it reloads.
- **PATCH semantics.** Omitted fields are left unchanged. `description` and `due_date`
  accept an explicit `null` to clear the value; `name` and `status` cannot be null. An empty
  body is rejected with 422.
- **The organization always comes from the path.** Bodies reject unknown fields, so a
  client-supplied `org_id` returns 422.
- **Text** that PostgreSQL cannot store (NUL characters, lone surrogates) returns 422.

### Errors

Errors use one shape, `{"code": "...", "message": "..."}`, except request validation (422),
which keeps FastAPI's standard `detail` list.

| Status | When |
|---|---|
| 401 | missing, malformed, expired, not-yet-valid or wrongly signed token; wrong issuer or audience |
| 403 | member of the organization, but the role does not allow the action |
| 404 | organization, project or invitation is outside the caller's scope, or does not exist |
| 500 | unexpected error; the response names no cause, the server log has the traceback |
| 503 | `auth_unavailable`: signing keys cannot be loaded from Keycloak and none are cached, or the token's key is unknown and a fetch is still running; `database_unavailable`: PostgreSQL is unreachable, does not answer or takes too long |

Waiting for PostgreSQL is bounded: 5 s to connect, 5 s for a free pooled connection, 5 s per
statement (enforced by the server, lock waits included) and 7 s for any reply (enforced by
the client, in case the server is frozen). After a `database_unavailable` on a write, read
the resource before retrying: the connection may have been lost after the commit.

Invitation acceptance checks run in a fixed order:

| Order | Check | Status | `code` |
|---|---|---|---|
| 1 | token has `email_verified: true` and an email | 403 | `email_not_verified` |
| 2 | an invitation with this code exists | 404 | `invitation_invalid` |
| 3 | the token email matches the invitation | 403 | `email_mismatch` |
| 4 | not accepted before | 409 | `invitation_already_used` |
| 5 | not expired (48 h) | 410 | `invitation_expired` |
| 6 | not revoked, not replaced by a newer invitation, and the inviter is still an admin of the organization | 410 | `invitation_revoked` |

An existing member keeps their current role; the response then has `already_member: true`.

Revoking takes the `id` from the response that issued the invitation. Without it, a new
invitation to the same address has the same effect on the old code.

## Authentication and authorization

```
Browser (Swagger UI) --PKCE login--> Keycloak (localhost:8080)
        |  access token (iss = http://localhost:8080/realms/client-portal, aud = client-portal-api)
        v
FastAPI --JWKS over the Compose network--> http://keycloak:8080/.../certs
        |
        v
PostgreSQL: users (issuer, subject) -> memberships (org_id, role) -> projects (org_id)
```

- **Swagger UI client.** `client-portal-swagger` is a public OAuth client: standard flow
  only, PKCE `S256` required, no direct access grants, a single redirect URI
  (`/docs/oauth2-redirect`). An audience mapper adds `client-portal-api` to access tokens.
- **Issuer and JWKS URL are separate settings.** `KC_HOSTNAME=http://localhost:8080` makes
  Keycloak issue the browser-facing issuer even for requests over the Compose network, and
  `OIDC_JWKS_URL` points the API at `keycloak:8080` for keys. Validation works the same
  from Swagger UI and inside Compose.
- **Token validation.** Signature against the configured JWKS endpoint, only the configured
  asymmetric algorithms (RS256 by default; `none` and HS* are refused at startup), `kid`
  must match a signing key, exact `iss`, `aud` must contain the API audience, `exp`
  required, `nbf` and `iat` checked when present.
- **Signing keys** are cached for 10 minutes and refetched after that or on an unknown `kid`
  (rotation), with at most one fetch every 30 s, failed ones included. Stale keys keep
  working during a Keycloak outage. If Keycloak hangs instead of refusing connections, only
  the request that started the fetch waits for the timeout (5 s); the others use the cached
  keys, and a token whose key is not cached gets `503` until the fetch ends. With no keys cached yet, requests get `503` until a later fetch succeeds.
- **Users** are identified by `(issuer, subject)` and created on their first authenticated
  request. The stored email is informational; `/v1/me` and invitation acceptance use the
  email in the current token, never the stored copy.
- **Authorization.** Each organization-scoped operation reads the caller's membership in the
  same database transaction as the work itself. For writes the admin check takes
  `SELECT ... FOR SHARE` on the membership row, and the project row is locked with
  `FOR UPDATE`, so check and update happen in one transaction against a consistent role.
- **Invitation codes** are 256-bit random values (`secrets.token_urlsafe(32)`). Only their
  SHA-256 hash is stored, in a unique column. Acceptance locks the invitation row
  (`FOR UPDATE`), inserts the membership with `ON CONFLICT DO NOTHING` and marks the
  invitation accepted in one transaction, so concurrent attempts have exactly one winner.
  Issuing, revoking and accepting lock rows in one order (membership, organization,
  invitation), so a code is either accepted or revoked, never both. Emails go through one
  normalization function (trim, lowercase) on both sides.
- **Logging.** Access tokens, invitation codes and secrets are never logged. As a safety net
  a redaction filter scrubs bearer tokens, JWTs and `code=` / `state=` query values, which
  covers the OAuth2 redirect line in uvicorn's access log. Bound SQL parameters are left
  out of database errors.

## Data model

| Table | Key columns |
|---|---|
| `users` | `id` UUID, `issuer`, `subject`, `email`, `created_at`; unique `(issuer, subject)` |
| `organizations` | `id` UUID, `name`, `created_at` |
| `memberships` | PK `(org_id, user_id)`, FKs to both, `role` (`admin` / `viewer`), `created_at`; index on `user_id` |
| `projects` | `id` UUID, `org_id` FK, `name`, `description`, `status` (`planned` / `in_progress` / `completed`), `due_date` DATE, `created_at`, `updated_at`; index `(org_id, created_at, id)` |
| `invitations` | `id` UUID, `org_id` FK, `email` (normalized), `role`, `token_hash` unique, `created_by` FK, `expires_at`, `accepted_at`, `revoked_at` |

UUIDs are generated by the application. Timestamps are `timestamptz` written in UTC; the
connection time zone is pinned to UTC.

## Development

Integration tests run against a real PostgreSQL migrated with Alembic. The Compose Postgres
works; the test suite creates the `client_portal_test` database if it is missing.

```bash
python3.13 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
docker compose up --detach --wait postgres
export TEST_DATABASE_URL=postgresql+psycopg://client_portal:local-demo-db-password@localhost:5432/client_portal_test
.venv/bin/python -m pytest -q
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

Integration tests replace only Keycloak's JWKS endpoint, with locally generated RSA keys;
the validation code path is the real one. They cover admin create and update, viewer read
and write denial, different roles for one user across organizations, foreign organization
and foreign project access (including a foreign project id paired with an accessible
organization id), missing, expired, not-yet-valid and wrongly signed tokens, wrong issuer
and audience, a hanging JWKS endpoint, all invitation outcomes including races between
acceptance, revocation and re-invitation, an unreachable and a frozen database, migration
round-trips and model/migration drift, and log hygiene.

The end-to-end smoke test needs the full stack (see Quick start) and signs in through
Keycloak's real login page with Authorization Code + PKCE:

```bash
E2E_API_URL=http://localhost:8000 .venv/bin/python -m pytest -q -m e2e tests/e2e
```

Dependencies are pinned: direct ones in `pyproject.toml`, the full tree in
`requirements.txt` (runtime) and `requirements-dev.txt`, regenerated with the `uv pip compile`
command at the top of each file. Container images and GitHub Actions (by commit SHA) are
pinned as well.

## CI and release

- [`.github/workflows/ci.yml`](.github/workflows/ci.yml): Ruff lint and format check;
  integration tests against a PostgreSQL service after an explicit `alembic upgrade head`;
  an end-to-end job that builds the image, starts Compose, migrates, seeds twice and runs the
  Keycloak smoke test.
- [`.github/workflows/release.yml`](.github/workflows/release.yml): on a `vX.Y.Z` tag, runs
  CI and publishes the image to GitHub Container Registry.

## Layout

```
client_portal/
  api/          HTTP routes, request/response schemas, error mapping
  auth/         token validation (tokens.py), current user (current_user.py), roles (access.py)
  services/     business operations; each owns exactly one transaction
  models.py     SQLAlchemy models
  seed.py, cli.py   demo data and the seed-demo command
migrations/     Alembic environment and versions
keycloak/       realm import for local Keycloak
tests/          integration tests; tests/e2e for the Compose smoke test
```

## Out of scope

Public organization registration, membership removal, role changes, listing open invitations
and invitation email delivery are not part of the MVP. Keycloak runs in dev mode for local use only; a production
deployment needs TLS, a database-backed Keycloak and its own secrets management.
