"""Organization-scoped authorization. Keycloak proves who the caller is; the role in each
organization comes from PostgreSQL on every request, inside the caller's transaction."""

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from client_portal.errors import NotFoundError, PermissionDeniedError
from client_portal.models import Membership, Role

ORGANIZATION_NOT_FOUND = "Organization not found"


def require_member(session: Session, *, org_id: uuid.UUID, user_id: uuid.UUID) -> Role:
    """Return the caller's role, or 404 so non-members cannot probe which organizations exist."""
    role = session.scalar(
        select(Membership.role).where(Membership.org_id == org_id, Membership.user_id == user_id)
    )
    if role is None:
        raise NotFoundError(ORGANIZATION_NOT_FOUND)
    return Role(role)


def require_admin(session: Session, *, org_id: uuid.UUID, user_id: uuid.UUID) -> None:
    """Admin check for writes. FOR SHARE keeps the membership row from changing until the
    surrounding write transaction commits, so the check and the write see the same role."""
    role = session.scalar(
        select(Membership.role)
        .where(Membership.org_id == org_id, Membership.user_id == user_id)
        .with_for_update(read=True)
    )
    if role is None:
        raise NotFoundError(ORGANIZATION_NOT_FOUND)
    if role != Role.admin:
        raise PermissionDeniedError("Only organization admins can perform this action")
