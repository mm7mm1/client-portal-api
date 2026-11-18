import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from client_portal.auth.access import require_admin
from client_portal.emails import normalize_email
from client_portal.errors import (
    EmailMismatchError,
    EmailNotVerifiedError,
    InvitationAlreadyUsedError,
    InvitationExpiredError,
    InvitationNotFoundError,
)
from client_portal.models import Invitation, Membership, Role, utcnow

INVITATION_TTL = timedelta(hours=48)
CODE_BYTES = 32


def hash_code(code: str) -> str:
    # Codes carry 256 bits of randomness, so a fast unsalted hash is enough: there is
    # nothing to brute-force, and equality lookups stay indexable through token_hash.
    return hashlib.sha256(code.encode()).hexdigest()


@dataclass(frozen=True)
class IssuedInvitation:
    invitation: Invitation
    code: str


@dataclass(frozen=True)
class AcceptedInvitation:
    org_id: uuid.UUID
    role: Role
    already_member: bool


def create_invitation(
    session: Session, *, user_id: uuid.UUID, org_id: uuid.UUID, email: str, role: Role
) -> IssuedInvitation:
    code = secrets.token_urlsafe(CODE_BYTES)
    now = utcnow()
    invitation = Invitation(
        id=uuid.uuid4(),
        org_id=org_id,
        email=normalize_email(email),
        role=Role(role).value,
        token_hash=hash_code(code),
        created_by=user_id,
        expires_at=now + INVITATION_TTL,
        accepted_at=None,
    )
    with session.begin():
        require_admin(session, org_id=org_id, user_id=user_id)
        session.add(invitation)
    return IssuedInvitation(invitation=invitation, code=code)


def accept_invitation(
    session: Session,
    *,
    user_id: uuid.UUID,
    email: str | None,
    email_verified: bool,
    code: str,
) -> AcceptedInvitation:
    """Checks run in a fixed order: verified email, code exists, email matches, not used,
    not expired. The row lock serializes concurrent attempts on the same code."""
    if not email_verified or not email:
        raise EmailNotVerifiedError()

    now = utcnow()
    with session.begin():
        invitation = session.scalar(
            select(Invitation)
            .where(Invitation.token_hash == hash_code(code))
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if invitation is None:
            raise InvitationNotFoundError()
        if normalize_email(email) != invitation.email:
            raise EmailMismatchError()
        if invitation.accepted_at is not None:
            raise InvitationAlreadyUsedError()
        if invitation.expires_at <= now:
            raise InvitationExpiredError()

        # DO NOTHING keeps the role of an existing member: an invitation never demotes
        # or promotes anyone.
        inserted_role = session.scalar(
            insert(Membership)
            .values(org_id=invitation.org_id, user_id=user_id, role=invitation.role, created_at=now)
            .on_conflict_do_nothing(index_elements=["org_id", "user_id"])
            .returning(Membership.role)
        )
        role = inserted_role or session.scalar(
            select(Membership.role).where(
                Membership.org_id == invitation.org_id, Membership.user_id == user_id
            )
        )
        invitation.accepted_at = now

    return AcceptedInvitation(
        org_id=invitation.org_id, role=Role(role), already_member=inserted_role is None
    )
