FROM python:3.13.18-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN useradd --system --uid 10001 --no-create-home --home-dir /app app

COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY alembic.ini ./
COPY migrations ./migrations
COPY client_portal ./client_portal

USER app
EXPOSE 8000

# Migrations are deliberately not applied on startup: run `alembic upgrade head` explicitly.
CMD ["uvicorn", "client_portal.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
