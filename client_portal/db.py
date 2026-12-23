"""Database engine and session wiring."""

from collections.abc import Iterator

import psycopg
from fastapi import Request
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

CONNECT_TIMEOUT_SECONDS = 5
POOL_TIMEOUT_SECONDS = 5
STATEMENT_TIMEOUT_SECONDS = 5
# Longer than the statement timeout, so that a live server gets to report a slow query itself.
REPLY_TIMEOUT_SECONDS = 7


class BoundedConnection(psycopg.Connection):
    """Gives up on a server that stopped answering. statement_timeout is enforced by the
    server and TCP keepalives are answered by its kernel, so neither helps when the server
    process, or a proxy in front of it, is frozen."""

    def wait(self, gen, interval: float = 0.1, timeout: float | None = None):
        bound = REPLY_TIMEOUT_SECONDS if timeout is None else timeout
        try:
            return super().wait(gen, interval=interval, timeout=bound)
        except psycopg.errors._WaitTimeout:
            if timeout is not None:
                raise
            # The reply may still arrive, so nothing else can be sent on this connection.
            self.close()
            raise psycopg.OperationalError(f"no reply from the server in {bound} s") from None


def create_db_engine(url: str) -> Engine:
    engine = create_engine(
        url,
        pool_pre_ping=True,
        pool_timeout=POOL_TIMEOUT_SECONDS,
        # Error messages end up in the log; the values of a failed statement must not.
        hide_parameters=True,
        connect_args={
            "connect_timeout": CONNECT_TIMEOUT_SECONDS,
            "options": f"-c timezone=UTC -c statement_timeout={STATEMENT_TIMEOUT_SECONDS}s",
        },
    )

    @event.listens_for(engine, "do_connect")
    def connect(_dialect, _record, args, kwargs) -> BoundedConnection:
        return BoundedConnection.connect(*args, **kwargs)

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    # autobegin=False forces every service operation to open an explicit transaction,
    # so a write can never silently span two transactions or leak into the next one.
    return sessionmaker(engine, autobegin=False, expire_on_commit=False)


def get_db(request: Request) -> Iterator[Session]:
    session = request.app.state.session_factory()
    try:
        yield session
    finally:
        session.close()


def is_storable_text(value: str) -> bool:
    """JSON escapes can carry NUL characters and lone surrogates; PostgreSQL text cannot."""
    try:
        value.encode()
    except UnicodeEncodeError:
        return False
    return "\x00" not in value
