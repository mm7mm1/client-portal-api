"""Logging setup with a redaction safety net.

The code never logs tokens or invitation codes on purpose. The filter exists for the paths
we do not control: uvicorn's access log prints query strings, and Swagger UI's OAuth2
redirect lands on /docs/oauth2-redirect?code=... with a Keycloak authorization code."""

import logging
import re
import sys

_PATTERNS = [
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"), "[REDACTED_JWT]"),
    (
        re.compile(r"(?i)\b(code|state|access_token|id_token|refresh_token|token)=[^&\s\"']+"),
        r"\1=[REDACTED]",
    ),
]


def redact(text: str) -> str:
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact(record.msg)
        if isinstance(record.args, tuple):
            # Keep the tuple shape: uvicorn's access formatter unpacks it positionally.
            record.args = tuple(redact(a) if isinstance(a, str) else a for a in record.args)
        return True


_HANDLER_NAME = "client_portal"


def configure_logging(level: str) -> None:
    app_logger = logging.getLogger("client_portal")
    app_logger.setLevel(level.upper())
    if not any(h.get_name() == _HANDLER_NAME for h in app_logger.handlers):
        handler = logging.StreamHandler(sys.stdout)
        handler.set_name(_HANDLER_NAME)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        handler.addFilter(RedactingFilter())
        app_logger.addHandler(handler)

    for name in ("uvicorn.access", "uvicorn.error"):
        logger = logging.getLogger(name)
        if not any(isinstance(f, RedactingFilter) for f in logger.filters):
            logger.addFilter(RedactingFilter())
