"""Command line entry point: python -m client_portal.cli seed-demo"""

import argparse
import os
import sys

from client_portal.db import create_db_engine, create_session_factory
from client_portal.seed import seed_demo


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"{name} is not set")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m client_portal.cli")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "seed-demo",
        help="Insert the demo organizations, users, memberships and projects (idempotent)",
    )
    parser.parse_args(argv)

    # Seeded users must carry the exact issuer the API validates, or logins won't match.
    issuer = _require_env("OIDC_ISSUER")
    engine = create_db_engine(_require_env("DATABASE_URL"))
    try:
        result = seed_demo(create_session_factory(engine), issuer=issuer)
    finally:
        engine.dispose()
    print(
        "Demo seed complete. New rows: "
        f"organizations={result.organizations} users={result.users} "
        f"memberships={result.memberships} projects={result.projects}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
