import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text

from client_portal.api.schemas import HealthStatus

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", response_model=HealthStatus, summary="Liveness: the process is running")
async def live() -> HealthStatus:
    # Async on purpose: it must answer even when every worker thread is busy.
    return HealthStatus(status="ok")


@router.get(
    "/ready",
    response_model=HealthStatus,
    summary="Readiness: PostgreSQL accepts queries",
    responses={503: {"model": HealthStatus, "description": "PostgreSQL is unreachable"}},
)
def ready(request: Request) -> HealthStatus | JSONResponse:
    try:
        with request.app.state.engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception as exc:
        logger.warning("Readiness check failed: %s", type(exc).__name__)
        return JSONResponse(status_code=503, content={"status": "unavailable"})
    return HealthStatus(status="ok")
