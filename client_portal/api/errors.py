"""Maps domain and authentication errors to HTTP responses and documents them in OpenAPI."""

import json
import logging
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from starlette.exceptions import HTTPException as StarletteHTTPException

from client_portal.api.schemas import ErrorResponse
from client_portal.auth.current_user import AuthenticationError
from client_portal.auth.tokens import KeySetUnavailableError
from client_portal.errors import (
    DomainError,
    EmailMismatchError,
    EmailNotVerifiedError,
    InvitationAlreadyUsedError,
    InvitationExpiredError,
    InvitationNotFoundError,
    InvitationRevokedError,
    NotFoundError,
    PermissionDeniedError,
)

logger = logging.getLogger(__name__)

STATUS_BY_ERROR: dict[type[DomainError], int] = {
    NotFoundError: 404,
    PermissionDeniedError: 403,
    InvitationNotFoundError: 404,
    InvitationExpiredError: 410,
    InvitationAlreadyUsedError: 409,
    InvitationRevokedError: 410,
    EmailNotVerifiedError: 403,
    EmailMismatchError: 403,
}


def _error(status_code: int, code: str, message: str, headers: dict | None = None) -> JSONResponse:
    body = ErrorResponse(code=code, message=message).model_dump()
    return JSONResponse(status_code=status_code, content=body, headers=headers)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(DomainError)
    async def domain_error(_: Request, exc: DomainError) -> JSONResponse:
        status_code = next(
            (STATUS_BY_ERROR[cls] for cls in type(exc).__mro__ if cls in STATUS_BY_ERROR), 400
        )
        return _error(status_code, exc.code, exc.message)

    @app.exception_handler(AuthenticationError)
    async def authentication_error(_: Request, exc: AuthenticationError) -> JSONResponse:
        challenge = "Bearer" if exc.code == "not_authenticated" else 'Bearer error="invalid_token"'
        return _error(401, exc.code, exc.message, headers={"WWW-Authenticate": challenge})

    @app.exception_handler(KeySetUnavailableError)
    async def key_set_unavailable(_: Request, exc: KeySetUnavailableError) -> JSONResponse:
        logger.error("Cannot validate tokens: %s", exc)
        return _error(503, "auth_unavailable", "Token validation is temporarily unavailable")

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return _error(exc.status_code, code, str(exc.detail), headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> Response:
        # FastAPI's own handler fails on some of the input it echoes back. ASCII escapes keep
        # lone surrogates encodable; NaN and Infinity, which Python's parser accepts but JSON
        # cannot express, become strings; a body that is not JSON may hold any bytes.
        errors = jsonable_encoder(
            exc.errors(), custom_encoder={bytes: lambda raw: raw.decode(errors="replace")}
        )
        detail = json.loads(json.dumps(errors), parse_constant=str)
        return Response(
            json.dumps({"detail": detail}), status_code=422, media_type="application/json"
        )

    async def database_unavailable(_: Request, exc: Exception) -> JSONResponse:
        cause = getattr(exc, "orig", None) or exc
        logger.error("Database unavailable: %s: %s", type(cause).__name__, str(cause))
        return _error(503, "database_unavailable", "The database is temporarily unavailable")

    for database_error in (OperationalError, InterfaceError, PoolTimeoutError):
        app.add_exception_handler(database_error, database_unavailable)

    @app.exception_handler(Exception)
    async def unexpected_error(_: Request, exc: Exception) -> JSONResponse:
        # The exception still propagates to the server, which logs the traceback.
        return _error(500, "internal_error", "Internal server error")


_DESCRIPTIONS = {
    401: "Missing, malformed, expired or otherwise invalid bearer token",
    403: "The caller is a member of the organization, but its role does not allow the action",
    404: "The resource does not exist or is outside the caller's organizations",
    500: "Unexpected server error",
    503: "The database is unavailable, or signing keys could not be loaded from the "
    "identity provider",
}


def error_responses(*status_codes: int) -> dict[int | str, dict[str, Any]]:
    return {
        code: {"model": ErrorResponse, "description": _DESCRIPTIONS[code]}
        for code in (*status_codes, 500, 503)
    }


def _examples(*errors: DomainError) -> dict[str, Any]:
    return {
        "application/json": {
            "examples": {
                err.code: {"value": {"code": err.code, "message": err.message}} for err in errors
            }
        }
    }


ACCEPT_INVITATION_RESPONSES: dict[int | str, dict[str, Any]] = {
    **error_responses(401),
    403: {
        "model": ErrorResponse,
        "description": "The token's email is not verified, or differs from the invited email",
        "content": _examples(EmailNotVerifiedError(), EmailMismatchError()),
    },
    404: {
        "model": ErrorResponse,
        "description": "Invalid code: no invitation has this code",
        "content": _examples(InvitationNotFoundError()),
    },
    409: {
        "model": ErrorResponse,
        "description": "Already used: the invitation was accepted before",
        "content": _examples(InvitationAlreadyUsedError()),
    },
    410: {
        "model": ErrorResponse,
        "description": "Expired after 48 hours, revoked, replaced by a newer invitation, or "
        "issued by someone who is no longer an admin of the organization",
        "content": _examples(InvitationExpiredError(), InvitationRevokedError()),
    },
}

REVOKE_INVITATION_RESPONSES: dict[int | str, dict[str, Any]] = {
    **error_responses(401, 403, 404),
    409: {
        "model": ErrorResponse,
        "description": "Already used: the invitation was accepted and cannot be revoked",
        "content": _examples(InvitationAlreadyUsedError()),
    },
}
