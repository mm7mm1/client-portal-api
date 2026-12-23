import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from client_portal.api.errors import (
    ACCEPT_INVITATION_RESPONSES,
    REVOKE_INVITATION_RESPONSES,
    error_responses,
)
from client_portal.api.schemas import (
    InvitationAccept,
    InvitationAccepted,
    InvitationCreate,
    InvitationCreated,
)
from client_portal.auth.current_user import CurrentUserDep
from client_portal.db import get_db
from client_portal.services import invitations

router = APIRouter(prefix="/v1", tags=["invitations"])

DbSession = Annotated[Session, Depends(get_db)]


@router.post(
    "/organizations/{org_id}/invitations",
    response_model=InvitationCreated,
    status_code=201,
    summary="Invite a teammate (admin)",
    description=(
        "Returns the one-time code exactly once, with `Cache-Control: no-store`. "
        "Share it with the invitee out of band; it expires after 48 hours. Earlier "
        "unaccepted invitations of the same address stop working."
    ),
    responses=error_responses(401, 403, 404),
)
def create_invitation(
    org_id: uuid.UUID,
    body: InvitationCreate,
    user: CurrentUserDep,
    session: DbSession,
    response: Response,
) -> InvitationCreated:
    issued = invitations.create_invitation(
        session, user_id=user.id, org_id=org_id, email=body.email, role=body.role
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    invitation = issued.invitation
    return InvitationCreated(
        id=invitation.id,
        org_id=invitation.org_id,
        email=invitation.email,
        role=invitation.role,
        expires_at=invitation.expires_at,
        code=issued.code,
    )


@router.delete(
    "/organizations/{org_id}/invitations/{invitation_id}",
    status_code=204,
    summary="Revoke an invitation (admin)",
    description=(
        "The code stops working at once. Repeating the call, or revoking an expired "
        "invitation, returns 204 again. An accepted invitation returns 409."
    ),
    responses=REVOKE_INVITATION_RESPONSES,
)
def revoke_invitation(
    org_id: uuid.UUID, invitation_id: uuid.UUID, user: CurrentUserDep, session: DbSession
) -> None:
    invitations.revoke_invitation(
        session, user_id=user.id, org_id=org_id, invitation_id=invitation_id
    )


@router.post(
    "/invitations/accept",
    response_model=InvitationAccepted,
    summary="Accept an invitation",
    description=(
        "The code travels in the JSON body, never in the URL. Requires a verified email in "
        "the access token that matches the invited address. Checks run in this order: "
        "verified email (403), code exists (404), email matches (403), not used (409), "
        "not expired (410), not revoked or replaced and the inviter is still an admin (410)."
    ),
    responses=ACCEPT_INVITATION_RESPONSES,
)
def accept_invitation(
    body: InvitationAccept, user: CurrentUserDep, session: DbSession
) -> InvitationAccepted:
    accepted = invitations.accept_invitation(
        session,
        user_id=user.id,
        email=user.email,
        email_verified=user.email_verified,
        code=body.code,
    )
    return InvitationAccepted(
        org_id=accepted.org_id, role=accepted.role, already_member=accepted.already_member
    )
