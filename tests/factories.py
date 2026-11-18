"""Test helpers: RSA signing keys, access token minting and direct database fixtures."""

import json
import time
import uuid
from dataclasses import dataclass
from datetime import date
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy.orm import Session, sessionmaker

from client_portal.models import Membership, Organization, Project, Role, User, utcnow

TEST_ISSUER = "https://id.example.test/realms/client-portal"
TEST_AUDIENCE = "client-portal-api"


@dataclass(frozen=True)
class SigningKey:
    kid: str
    private_key: rsa.RSAPrivateKey

    @classmethod
    def generate(cls, kid: str) -> "SigningKey":
        return cls(kid, rsa.generate_private_key(public_exponent=65537, key_size=2048))

    def public_jwk(self) -> dict[str, Any]:
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.private_key.public_key()))
        return {**jwk, "kid": self.kid, "use": "sig", "alg": "RS256"}


class TokenFactory:
    def __init__(self, key: SigningKey) -> None:
        self._key = key

    def __call__(
        self,
        subject: str,
        *,
        email: str | None = None,
        email_verified: bool = True,
        issuer: str = TEST_ISSUER,
        audience: str | list[str] = TEST_AUDIENCE,
        expires_in: int = 300,
        not_before: int | None = None,
        key: SigningKey | None = None,
        omit: tuple[str, ...] = (),
    ) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": issuer,
            "sub": subject,
            "aud": audience,
            "iat": now,
            "exp": now + expires_in,
            "email_verified": email_verified,
        }
        if email is not None:
            claims["email"] = email
        if not_before is not None:
            claims["nbf"] = not_before
        for name in omit:
            claims.pop(name, None)
        signer = key or self._key
        return jwt.encode(
            claims, signer.private_key, algorithm="RS256", headers={"kid": signer.kid}
        )

    def for_person(self, person: "Person", **kwargs: Any) -> str:
        kwargs.setdefault("email", person.email)
        return self(person.subject, **kwargs)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@dataclass(frozen=True)
class Person:
    id: uuid.UUID
    subject: str
    email: str


def add_user(factory: sessionmaker[Session], name: str, *, issuer: str = TEST_ISSUER) -> Person:
    person = Person(id=uuid.uuid4(), subject=f"sub-{name}", email=f"{name}@example.org")
    with factory() as session, session.begin():
        session.add(
            User(
                id=person.id,
                issuer=issuer,
                subject=person.subject,
                email=person.email,
                created_at=utcnow(),
            )
        )
    return person


def add_org(factory: sessionmaker[Session], name: str) -> uuid.UUID:
    org_id = uuid.uuid4()
    with factory() as session, session.begin():
        session.add(Organization(id=org_id, name=name, created_at=utcnow()))
    return org_id


def add_member(
    factory: sessionmaker[Session], org_id: uuid.UUID, person: Person, role: Role
) -> None:
    with factory() as session, session.begin():
        session.add(
            Membership(org_id=org_id, user_id=person.id, role=role.value, created_at=utcnow())
        )


def add_project(
    factory: sessionmaker[Session],
    org_id: uuid.UUID,
    name: str,
    *,
    status: str = "planned",
    due_date: date | None = None,
) -> uuid.UUID:
    project_id = uuid.uuid4()
    now = utcnow()
    with factory() as session, session.begin():
        session.add(
            Project(
                id=project_id,
                org_id=org_id,
                name=name,
                description=None,
                status=status,
                due_date=due_date,
                created_at=now,
                updated_at=now,
            )
        )
    return project_id


def load_project(factory: sessionmaker[Session], project_id: uuid.UUID) -> Project | None:
    with factory() as session, session.begin():
        return session.get(Project, project_id)
