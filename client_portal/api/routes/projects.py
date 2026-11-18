import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.orm import Session

from client_portal.api.errors import error_responses
from client_portal.api.schemas import ProjectCreate, ProjectOut, ProjectPageOut, ProjectUpdate
from client_portal.auth.current_user import CurrentUserDep
from client_portal.db import get_db
from client_portal.models import ProjectStatus
from client_portal.services import projects

router = APIRouter(prefix="/v1/organizations/{org_id}/projects", tags=["projects"])

DbSession = Annotated[Session, Depends(get_db)]
MAX_PAGE_SIZE = 100
MAX_OFFSET = 10_000


@router.get(
    "",
    response_model=ProjectPageOut,
    summary="List projects in an organization",
    description="Ordered by creation time, oldest first, with the project id as tiebreaker.",
    responses=error_responses(401, 404),
)
def list_projects(
    org_id: uuid.UUID,
    user: CurrentUserDep,
    session: DbSession,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 20,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
    status: ProjectStatus | None = None,
) -> ProjectPageOut:
    page = projects.list_projects(
        session, user_id=user.id, org_id=org_id, limit=limit, offset=offset, status=status
    )
    return ProjectPageOut(
        items=[ProjectOut.model_validate(p) for p in page.items],
        total=page.total,
        limit=limit,
        offset=offset,
    )


@router.post(
    "",
    response_model=ProjectOut,
    status_code=201,
    summary="Create a project (admin)",
    responses=error_responses(401, 403, 404),
)
def create_project(
    org_id: uuid.UUID,
    body: ProjectCreate,
    user: CurrentUserDep,
    session: DbSession,
    request: Request,
    response: Response,
) -> ProjectOut:
    project = projects.create_project(
        session,
        user_id=user.id,
        org_id=org_id,
        name=body.name,
        description=body.description,
        status=body.status,
        due_date=body.due_date,
    )
    response.headers["Location"] = str(
        request.url_for("get_project", org_id=org_id, project_id=project.id).path
    )
    return ProjectOut.model_validate(project)


@router.get(
    "/{project_id}",
    response_model=ProjectOut,
    summary="Read a project",
    responses=error_responses(401, 404),
)
def get_project(
    org_id: uuid.UUID, project_id: uuid.UUID, user: CurrentUserDep, session: DbSession
) -> ProjectOut:
    project = projects.get_project(session, user_id=user.id, org_id=org_id, project_id=project_id)
    return ProjectOut.model_validate(project)


@router.patch(
    "/{project_id}",
    response_model=ProjectOut,
    summary="Update a project (admin)",
    responses=error_responses(401, 403, 404),
)
def update_project(
    org_id: uuid.UUID,
    project_id: uuid.UUID,
    body: ProjectUpdate,
    user: CurrentUserDep,
    session: DbSession,
) -> ProjectOut:
    project = projects.update_project(
        session, user_id=user.id, org_id=org_id, project_id=project_id, changes=body.changes()
    )
    return ProjectOut.model_validate(project)
