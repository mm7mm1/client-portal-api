import asyncio
import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import Engine, text

from client_portal.api.schemas import HealthStatus

logger = logging.getLogger(__name__)

# Below the 3 s that the Compose health check waits for an answer.
READY_TIMEOUT_SECONDS = 2.0

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", response_model=HealthStatus, summary="Liveness: the process is running")
async def live() -> HealthStatus:
    # Async on purpose: it must answer even when every worker thread is busy.
    return HealthStatus(status="ok")


def _query(engine: Engine) -> None:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))


@router.get(
    "/ready",
    response_model=HealthStatus,
    summary="Readiness: PostgreSQL accepts queries",
    responses={503: {"model": HealthStatus, "description": "PostgreSQL is unreachable"}},
)
async def ready(request: Request) -> HealthStatus | JSONResponse:
    try:
        # The probe answers on time even if the database never does; the query itself ends
        # later, when the driver gives up.
        await asyncio.wait_for(
            asyncio.to_thread(_query, request.app.state.engine), READY_TIMEOUT_SECONDS
        )
    except Exception as exc:
        logger.warning("Readiness check failed: %s", type(exc).__name__)
        return JSONResponse(status_code=503, content={"status": "unavailable"})
    return HealthStatus(status="ok")
