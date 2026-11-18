"""Idempotent demo data. Subjects match the user ids in keycloak/realm-client-portal.json,
so the seeded memberships apply to real demo logins. Re-running never overwrites rows
(an admin's later edits survive) and never duplicates them."""

import uuid
from dataclasses import dataclass
from datetime import date

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, sessionmaker

from client_portal.models import (
    Membership,
    Organization,
    Project,
    ProjectStatus,
    Role,
    User,
    utcnow,
)

# Fixed namespace so organization and project ids are stable across runs and machines.
DEMO_NAMESPACE = uuid.UUID("dbefed3b-1720-4922-aa71-404283d97cad")


@dataclass(frozen=True)
class DemoUser:
    username: str
    subject: str
    email: str


DEMO_USERS = {
    "alice": DemoUser("alice", "8fe67f62-c433-4643-a738-03036c67b261", "alice@aurora.example"),
    "bob": DemoUser("bob", "0dee33cc-d823-4d78-9cb2-9b2bd19d0113", "bob@borealis.example"),
    "carol": DemoUser("carol", "f93d2cf7-944f-4764-a1f3-5d4c75be6442", "carol@cirrus.example"),
}
# Keycloak-only accounts, provisioned on first login: dana demonstrates accepting an
# invitation, erin (unverified email) demonstrates the rejection.
INVITEE_USERNAMES = ("dana", "erin")

DEMO_ORGANIZATIONS = {
    "aurora": "Aurora Bakery",
    "borealis": "Borealis Outfitters",
    "cirrus": "Cirrus Analytics",
}

# alice is admin in A, viewer in B and not a member of C: one token, three outcomes.
DEMO_MEMBERSHIPS = [
    ("aurora", "alice", Role.admin),
    ("borealis", "alice", Role.viewer),
    ("borealis", "bob", Role.admin),
    ("cirrus", "carol", Role.admin),
]

DEMO_PROJECTS = [
    ("aurora", "Online ordering", "Pre-orders for cakes with pickup slots.",
     ProjectStatus.in_progress, date(2026, 12, 18)),
    ("aurora", "Holiday menu photos", "Product shoot for the winter menu.",
     ProjectStatus.planned, date(2027, 1, 15)),
    ("aurora", "Loyalty card launch", None, ProjectStatus.completed, date(2026, 10, 30)),
    ("borealis", "Spring catalogue", "Catalogue layout and copy for 2027.",
     ProjectStatus.planned, date(2027, 2, 28)),
    ("borealis", "Warehouse map", "Interactive stock map for store staff.",
     ProjectStatus.in_progress, None),
    ("cirrus", "Quarterly report portal", "Self-service quarterly reports for clients.",
     ProjectStatus.in_progress, date(2027, 3, 31)),
]  # fmt: skip


def organization_id(key: str) -> uuid.UUID:
    return uuid.uuid5(DEMO_NAMESPACE, f"organization:{key}")


def project_id(org_key: str, name: str) -> uuid.UUID:
    return uuid.uuid5(DEMO_NAMESPACE, f"project:{org_key}:{name}")


@dataclass(frozen=True)
class SeedResult:
    organizations: int
    users: int
    memberships: int
    projects: int


def _inserted(session: Session, statement) -> int:
    return len(session.execute(statement).all())


def seed_demo(session_factory: sessionmaker[Session], *, issuer: str) -> SeedResult:
    """Insert missing demo rows in one transaction; returns how many rows were new."""
    now = utcnow()
    with session_factory() as session, session.begin():
        orgs = _inserted(
            session,
            insert(Organization)
            .values(
                [
                    {"id": organization_id(key), "name": name, "created_at": now}
                    for key, name in DEMO_ORGANIZATIONS.items()
                ]
            )
            .on_conflict_do_nothing(index_elements=["id"])
            .returning(Organization.id),
        )
        users = _inserted(
            session,
            insert(User)
            .values(
                [
                    {
                        "id": uuid.uuid4(),
                        "issuer": issuer,
                        "subject": u.subject,
                        "email": u.email,
                        "created_at": now,
                    }
                    for u in DEMO_USERS.values()
                ]
            )
            .on_conflict_do_nothing(index_elements=["issuer", "subject"])
            .returning(User.id),
        )
        # A demo user may have logged in before seeding, so look ids up instead of
        # assuming the ones generated above.
        user_ids = dict(
            session.execute(
                select(User.subject, User.id).where(
                    User.issuer == issuer,
                    User.subject.in_([u.subject for u in DEMO_USERS.values()]),
                )
            ).all()
        )
        memberships = _inserted(
            session,
            insert(Membership)
            .values(
                [
                    {
                        "org_id": organization_id(org_key),
                        "user_id": user_ids[DEMO_USERS[username].subject],
                        "role": role.value,
                        "created_at": now,
                    }
                    for org_key, username, role in DEMO_MEMBERSHIPS
                ]
            )
            .on_conflict_do_nothing(index_elements=["org_id", "user_id"])
            .returning(Membership.org_id),
        )
        projects = _inserted(
            session,
            insert(Project)
            .values(
                [
                    {
                        "id": project_id(org_key, name),
                        "org_id": organization_id(org_key),
                        "name": name,
                        "description": description,
                        "status": status.value,
                        "due_date": due,
                        "created_at": now,
                        "updated_at": now,
                    }
                    for org_key, name, description, status, due in DEMO_PROJECTS
                ]
            )
            .on_conflict_do_nothing(index_elements=["id"])
            .returning(Project.id),
        )
    return SeedResult(organizations=orgs, users=users, memberships=memberships, projects=projects)
