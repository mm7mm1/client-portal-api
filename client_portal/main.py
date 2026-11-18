"""Application factory. Run with: uvicorn client_portal.main:create_app --factory"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI

from client_portal import __version__
from client_portal.api.errors import install_error_handlers
from client_portal.api.routes import health, invitations, me, projects
from client_portal.auth.current_user import SECURITY_SCHEME_NAME
from client_portal.auth.tokens import TokenValidator
from client_portal.config import Settings
from client_portal.db import create_db_engine, create_session_factory
from client_portal.log import configure_logging

DESCRIPTION = """
Customers see the status and deadlines of projects in their organizations; organization
admins create and update projects and invite teammates. A user can hold a different role
in each organization.

**Sign in:** click *Authorize*, keep the prefilled client id, tick `openid`, and log in with
a demo Keycloak account. Swagger UI uses Authorization Code with PKCE and sends the access
token as a bearer token.
"""


def create_app(
    settings: Settings | None = None, *, token_validator: TokenValidator | None = None
) -> FastAPI:
    settings = settings or Settings()  # type: ignore[call-arg]  # values come from env
    configure_logging(settings.log_level)
    engine = create_db_engine(settings.database_url.get_secret_value())

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    app = FastAPI(
        title="Client Portal API",
        version=__version__,
        description=DESCRIPTION,
        lifespan=lifespan,
        swagger_ui_init_oauth={
            "clientId": settings.oidc_swagger_client_id,
            "usePkceWithAuthorizationCodeGrant": True,
            "scopes": "openid",
        },
        swagger_ui_parameters={"persistAuthorization": False},
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = create_session_factory(engine)
    app.state.token_validator = token_validator or TokenValidator.from_settings(settings)

    install_error_handlers(app)
    for router in (health.router, me.router, projects.router, invitations.router):
        app.include_router(router)

    def openapi() -> dict[str, Any]:
        if app.openapi_schema is None:
            schema = FastAPI.openapi(app)
            flow = schema["components"]["securitySchemes"][SECURITY_SCHEME_NAME]["flows"]
            flow["authorizationCode"]["authorizationUrl"] = settings.authorization_url
            flow["authorizationCode"]["tokenUrl"] = settings.token_url
        return app.openapi_schema

    app.openapi = openapi  # type: ignore[method-assign]
    return app
