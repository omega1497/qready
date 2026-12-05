# Build from the repository root:  docker build -f web/Dockerfile -t qready-web .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PORT=8000
WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY qready ./qready
COPY web ./web
RUN pip install --no-cache-dir . -r web/requirements.txt \
    && useradd --create-home --uid 10001 app

USER app
EXPOSE 8000
# --no-access-log: request paths contain no domains (POST body), but we log nothing we don't need.
CMD ["sh", "-c", "exec uvicorn web.app:app --host 0.0.0.0 --port ${PORT} --no-access-log"]
