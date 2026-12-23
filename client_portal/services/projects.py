import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from client_portal.auth.access import require_admin, require_member
from client_portal.errors import NotFoundError
from client_portal.models import Project, ProjectStatus, utcnow

PROJECT_NOT_FOUND = "Project not found"
UPDATABLE_FIELDS = frozenset({"name", "description", "status", "due_date"})


@dataclass(frozen=True)
class ProjectPage:
    items: list[Project]
    total: int


def list_projects(
    session: Session,
    *,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    limit: int,
    offset: int,
    status: ProjectStatus | None = None,
) -> ProjectPage:
    filters = [Project.org_id == org_id]
    if status is not None:
        filters.append(Project.status == status.value)
    with session.begin():
        require_member(session, org_id=org_id, user_id=user_id)
        total = session.scalar(select(func.count()).select_from(Project).where(*filters)) or 0
        items = session.scalars(
            select(Project)
            .where(*filters)
            # Ascending creation order puts new projects at the end, where they rarely move
            # the pages before them. Not a guarantee: created_at is taken before the commit,
            # so parallel creates can become visible in another order.
            .order_by(Project.created_at, Project.id)
            .limit(limit)
            .offset(offset)
        ).all()
    return ProjectPage(items=list(items), total=total)


def get_project(
    session: Session, *, user_id: uuid.UUID, org_id: uuid.UUID, project_id: uuid.UUID
) -> Project:
    with session.begin():
        require_member(session, org_id=org_id, user_id=user_id)
        project = session.scalar(
            select(Project).where(Project.id == project_id, Project.org_id == org_id)
        )
        if project is None:
            raise NotFoundError(PROJECT_NOT_FOUND)
    return project


def create_project(
    session: Session,
    *,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    name: str,
    description: str | None,
    status: ProjectStatus,
    due_date: date | None,
) -> Project:
    now = utcnow()
    project = Project(
        id=uuid.uuid4(),
        org_id=org_id,
        name=name,
        description=description,
        status=ProjectStatus(status).value,
        due_date=due_date,
        created_at=now,
        updated_at=now,
    )
    with session.begin():
        require_admin(session, org_id=org_id, user_id=user_id)
        session.add(project)
    return project


def update_project(
    session: Session,
    *,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    project_id: uuid.UUID,
    changes: Mapping[str, Any],
) -> Project:
    """Apply only the provided fields; a key mapped to None clears that column."""
    unknown = set(changes) - UPDATABLE_FIELDS
    if unknown:
        raise ValueError(f"fields cannot be updated: {sorted(unknown)}")

    with session.begin():
        require_admin(session, org_id=org_id, user_id=user_id)
        project = session.scalar(
            select(Project)
            .where(Project.id == project_id, Project.org_id == org_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if project is None:
            raise NotFoundError(PROJECT_NOT_FOUND)
        for field, value in changes.items():
            if field == "status":
                value = ProjectStatus(value).value
            setattr(project, field, value)
        project.updated_at = utcnow()
    return project
