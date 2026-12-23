"""Issuing, revoking and accepting invitations.

Every operation takes its row locks in the same order: membership, organization,
invitation. Concurrent operations on one invitation therefore wait for each other instead
of deadlocking."""

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from client_portal.auth.access import is_admin, require_admin
from client_portal.emails import normalize_email
from client_portal.errors import (
    EmailMismatchError,
    EmailNotVerifiedError,
    InvitationAlreadyUsedError,
    InvitationExpiredError,
    InvitationNotFoundError,
    InvitationRevokedError,
    NotFoundError,
)
from client_portal.models import Invitation, Membership, Organization, Role, utcnow

INVITATION_NOT_FOUND = "Invitation not found"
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
    """Issue a code and revoke earlier unaccepted invitations of the same address, so a
    corrected invitation replaces the mistaken one."""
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
        revoked_at=None,
    )
    with session.begin():
        require_admin(session, org_id=org_id, user_id=user_id)
        # One at a time per organization: two parallel invitations to the same address
        # would not see each other's row, and both codes would stay valid.
        session.execute(
            select(Organization.id).where(Organization.id == org_id).with_for_update(key_share=True)
        )
        session.execute(
            update(Invitation)
            .where(
                Invitation.org_id == org_id,
                Invitation.email == invitation.email,
                Invitation.accepted_at.is_(None),
                Invitation.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        session.add(invitation)
    return IssuedInvitation(invitation=invitation, code=code)


def revoke_invitation(
    session: Session, *, user_id: uuid.UUID, org_id: uuid.UUID, invitation_id: uuid.UUID
) -> None:
    """Idempotent: revoking a revoked or expired invitation succeeds and changes nothing
    for the invitee. An accepted one is refused, because the membership already exists."""
    with session.begin():
        require_admin(session, org_id=org_id, user_id=user_id)
        invitation = session.scalar(
            select(Invitation)
            .where(Invitation.id == invitation_id, Invitation.org_id == org_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if invitation is None:
            raise NotFoundError(INVITATION_NOT_FOUND)
        if invitation.accepted_at is not None:
            raise InvitationAlreadyUsedError()
        if invitation.revoked_at is None:
            invitation.revoked_at = utcnow()


def accept_invitation(
    session: Session,
    *,
    user_id: uuid.UUID,
    email: str | None,
    email_verified: bool,
    code: str,
) -> AcceptedInvitation:
    """Checks run in a fixed order: verified email, code exists, email matches, not used,
    not expired, not revoked and issued by someone who is still an admin. The row lock
    serializes concurrent attempts on the same code."""
    if not email_verified or not email:
        raise EmailNotVerifiedError()

    now = utcnow()
    by_code = Invitation.token_hash == hash_code(code)
    with session.begin():
        # These two columns never change, so they can be read before the invitation is
        # locked; the inviter's membership has to be locked first (see the module docstring).
        issued = session.execute(
            select(Invitation.org_id, Invitation.created_by).where(by_code)
        ).one_or_none()
        if issued is None:
            raise InvitationNotFoundError()
        inviter_is_admin = is_admin(session, org_id=issued.org_id, user_id=issued.created_by)
        invitation = session.scalar(
            select(Invitation)
            .where(by_code)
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
        if invitation.revoked_at is not None or not inviter_is_admin:
            raise InvitationRevokedError()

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
