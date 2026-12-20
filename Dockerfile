# LookalikeLog app image: ingest, web, worker and bot (not the page fetcher, see fetcher/Dockerfile).
FROM python:3.13.18-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY lookalikelog ./lookalikelog
COPY migrations ./migrations
COPY config ./config

RUN useradd --uid 10001 --create-home lookalikelog && mkdir -p /app/data && chown lookalikelog /app/data
USER lookalikelog
ENTRYPOINT ["python", "-m", "lookalikelog"]
