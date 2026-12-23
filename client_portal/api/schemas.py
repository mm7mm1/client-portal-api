"""Request and response bodies of the public HTTP API."""

import uuid
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    StringConstraints,
    model_validator,
)

from client_portal.db import is_storable_text
from client_portal.models import ProjectStatus, Role


def _require_storable(value: str) -> str:
    if not is_storable_text(value):
        raise ValueError("NUL characters and lone surrogates are not allowed")
    return value


Storable = AfterValidator(_require_storable)
ProjectName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200), Storable
]
ProjectDescription = Annotated[str, StringConstraints(max_length=5000), Storable]


class StrictInput(BaseModel):
    # Unknown keys are rejected, which is how a client-supplied org_id gets refused:
    # the organization always comes from the URL path.
    model_config = ConfigDict(extra="forbid")


def _drop_default(schema: dict[str, Any]) -> None:
    schema.pop("default", None)


def _optional_not_null() -> Any:
    """A field that may be omitted but not sent as null (defaults are not validated)."""
    return Field(default=None, json_schema_extra=_drop_default)


class ErrorResponse(BaseModel):
    code: str = Field(examples=["not_found"])
    message: str = Field(examples=["Organization not found"])


class HealthStatus(BaseModel):
    status: Literal["ok", "unavailable"]


class MembershipOut(BaseModel):
    org_id: uuid.UUID
    org_name: str
    role: Role


class MeOut(BaseModel):
    id: uuid.UUID
    issuer: str
    subject: str
    email: str | None
    email_verified: bool
    memberships: list[MembershipOut]


class OrganizationOut(BaseModel):
    id: uuid.UUID
    name: str
    role: Role = Field(description="The caller's role in this organization")


class OrganizationList(BaseModel):
    items: list[OrganizationOut]


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    org_id: uuid.UUID
    name: str
    description: str | None
    status: ProjectStatus
    due_date: date | None
    created_at: datetime
    updated_at: datetime


class ProjectPageOut(BaseModel):
    items: list[ProjectOut]
    total: int = Field(description="Number of projects matching the filter")
    limit: int
    offset: int


class ProjectCreate(StrictInput):
    name: ProjectName
    description: ProjectDescription | None = None
    status: ProjectStatus = ProjectStatus.planned
    due_date: date | None = None


class ProjectUpdate(StrictInput):
    """Partial update. Omitted fields stay as they are; `description` and `due_date`
    accept an explicit null to clear the value. `name` and `status` cannot be null."""

    name: ProjectName = _optional_not_null()
    description: ProjectDescription | None = None
    status: ProjectStatus = _optional_not_null()
    due_date: date | None = None

    @model_validator(mode="after")
    def _at_least_one_field(self) -> "ProjectUpdate":
        if not self.model_fields_set:
            raise ValueError("Provide at least one field to update")
        return self

    def changes(self) -> dict[str, Any]:
        return self.model_dump(exclude_unset=True)


class InvitationCreate(StrictInput):
    email: EmailStr
    role: Role = Role.viewer


class InvitationCreated(BaseModel):
    id: uuid.UUID
    org_id: uuid.UUID
    email: str
    role: Role
    expires_at: datetime
    code: str = Field(
        description="One-time invitation code. It is returned only in this response; "
        "the server stores just its SHA-256 hash."
    )


class InvitationAccept(StrictInput):
    code: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256), Storable
    ]


class InvitationAccepted(BaseModel):
    org_id: uuid.UUID
    role: Role = Field(description="The caller's role in the organization after acceptance")
    already_member: bool = Field(
        description="True when the caller was already a member; the existing role is kept"
    )
