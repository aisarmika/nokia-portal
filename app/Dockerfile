# syntax=docker/dockerfile:1
# Multi-arch (linux/arm64 for Raspberry Pi, linux/amd64 for testing).

FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/data/cache/xdg \
    TZ=Asia/Kuala_Lumpur

RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg ca-certificates tini tzdata \
 && rm -rf /var/lib/apt/lists/*

# Unprivileged runtime user. Default 1000:1000 as requested; note that on a
# Raspberry Pi uid 1000 is usually your login user (often in sudo/docker
# groups), so a dedicated uid (e.g. --build-arg PORTAL_UID=10001) is safer.
ARG PORTAL_UID=1000
ARG PORTAL_GID=1000
RUN groupadd --gid ${PORTAL_GID} portal \
 && useradd --uid ${PORTAL_UID} --gid portal --home-dir /nonexistent --shell /usr/sbin/nologin --no-create-home portal

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY portal ./portal

USER ${PORTAL_UID}:${PORTAL_GID}
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=4)"

ENTRYPOINT ["/usr/bin/tini", "--"]
# One worker on purpose: rate limits, stream slots and lockouts are in-process.
CMD ["uvicorn", "portal.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--workers", "1", "--no-access-log", "--no-server-header", "--timeout-graceful-shutdown", "5"]
