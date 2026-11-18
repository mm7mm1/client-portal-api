from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from client_portal.api.errors import error_responses
from client_portal.api.schemas import MembershipOut, MeOut, OrganizationList, OrganizationOut
from client_portal.auth.current_user import CurrentUserDep
from client_portal.db import get_db
from client_portal.services import users

router = APIRouter(prefix="/v1", tags=["me"])

DbSession = Annotated[Session, Depends(get_db)]


@router.get(
    "/me",
    response_model=MeOut,
    summary="Current user and memberships",
    responses=error_responses(401),
)
def read_me(user: CurrentUserDep, session: DbSession) -> MeOut:
    memberships = users.list_memberships(session, user_id=user.id)
    return MeOut(
        id=user.id,
        issuer=user.issuer,
        subject=user.subject,
        email=user.email,
        email_verified=user.email_verified,
        memberships=[
            MembershipOut(org_id=m.org_id, org_name=m.org_name, role=m.role) for m in memberships
        ],
    )


@router.get(
    "/organizations",
    response_model=OrganizationList,
    summary="Organizations the caller belongs to",
    tags=["organizations"],
    responses=error_responses(401),
)
def list_organizations(user: CurrentUserDep, session: DbSession) -> OrganizationList:
    memberships = users.list_memberships(session, user_id=user.id)
    return OrganizationList(
        items=[OrganizationOut(id=m.org_id, name=m.org_name, role=m.role) for m in memberships]
    )
