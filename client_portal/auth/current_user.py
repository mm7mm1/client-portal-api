"""FastAPI dependency that turns a bearer access token into a local user."""

import logging
import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Request, Security
from fastapi.security import OAuth2AuthorizationCodeBearer
from sqlalchemy.orm import Session

from client_portal.auth.tokens import InvalidTokenError, TokenValidator
from client_portal.db import get_db
from client_portal.emails import normalize_email
from client_portal.services import users

logger = logging.getLogger(__name__)

SECURITY_SCHEME_NAME = "keycloak"

# The real Keycloak URLs are written into the OpenAPI document by create_app(), because they
# come from runtime settings while this object is created at import time.
oauth2_scheme = OAuth2AuthorizationCodeBearer(
    authorizationUrl="configured-at-startup",
    tokenUrl="configured-at-startup",
    scheme_name=SECURITY_SCHEME_NAME,
    scopes={"openid": "OpenID Connect sign-in", "email": "Email address", "profile": "Name"},
    auto_error=False,
)


class AuthenticationError(Exception):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


@dataclass(frozen=True)
class CurrentUser:
    id: uuid.UUID
    issuer: str
    subject: str
    email: str | None
    email_verified: bool


def get_current_user(
    request: Request,
    token: Annotated[str | None, Security(oauth2_scheme)],
    session: Annotated[Session, Depends(get_db)],
) -> CurrentUser:
    if not token:
        raise AuthenticationError("not_authenticated", "Bearer access token is required")

    validator: TokenValidator = request.app.state.token_validator
    try:
        claims = validator.validate(token)
    except InvalidTokenError as exc:
        logger.info("Rejected access token: %s", exc.reason)
        raise AuthenticationError("invalid_token", "Access token is invalid or expired") from None

    user = users.get_or_create_user(
        session, issuer=claims.issuer, subject=claims.subject, email=claims.email
    )
    return CurrentUser(
        id=user.id,
        issuer=claims.issuer,
        subject=claims.subject,
        # From the token, not from the stored row: email_verified vouches only for the
        # address in the same token, and the row may hold an older, unverified one.
        email=normalize_email(claims.email) if claims.email else None,
        email_verified=claims.email_verified,
    )


CurrentUserDep = Annotated[CurrentUser, Depends(get_current_user)]
