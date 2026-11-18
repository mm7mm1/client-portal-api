import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from client_portal.emails import normalize_email
from client_portal.models import Membership, Organization, Role, User, utcnow


@dataclass(frozen=True)
class MembershipView:
    org_id: uuid.UUID
    org_name: str
    role: Role


def get_or_create_user(session: Session, *, issuer: str, subject: str, email: str | None) -> User:
    """Just-in-time provisioning keyed by (issuer, subject); the email is informational and
    follows the identity provider."""
    email = normalize_email(email) if email else None
    by_identity = select(User).where(User.issuer == issuer, User.subject == subject)
    with session.begin():
        user = session.scalar(by_identity)
        if user is None:
            # ON CONFLICT covers two first requests from the same person racing each other.
            session.execute(
                insert(User)
                .values(
                    id=uuid.uuid4(),
                    issuer=issuer,
                    subject=subject,
                    email=email,
                    created_at=utcnow(),
                )
                .on_conflict_do_nothing(index_elements=["issuer", "subject"])
            )
            user = session.scalars(by_identity).one()
        elif email is not None and user.email != email:
            user.email = email
    return user


def list_memberships(session: Session, *, user_id: uuid.UUID) -> list[MembershipView]:
    with session.begin():
        rows = session.execute(
            select(Organization.id, Organization.name, Membership.role)
            .join(Membership, Membership.org_id == Organization.id)
            .where(Membership.user_id == user_id)
            .order_by(Organization.name, Organization.id)
        ).all()
    return [MembershipView(org_id=row.id, org_name=row.name, role=Role(row.role)) for row in rows]
