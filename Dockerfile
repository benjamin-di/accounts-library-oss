# syntax=docker/dockerfile:1.7
FROM ghcr.io/astral-sh/uv:0.9.26@sha256:9a23023be68b2ed09750ae636228e903a54a05ea56ed03a934d00fe9fbeded4b AS uv
FROM python:3.12.14-slim-trixie@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f AS base
# glibc gives every thread its own heap and keeps freed memory in each; two heaps cut the peak by two thirds.
ENV MALLOC_ARENA_MAX=2 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/home/library \
    ACCOUNTS_LIBRARY_DATA_DIR=/data \
    PATH=/app/.venv/bin:$PATH
RUN useradd --uid 1000 --create-home library && mkdir -p /data && chown library:library /data
WORKDIR /app

FROM base AS build
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml README.md ./
RUN --mount=type=cache,target=/home/library/.cache/uv uv sync --no-dev --extra oidc --no-install-project
COPY src ./src
RUN --mount=type=cache,target=/home/library/.cache/uv uv sync --no-dev --extra oidc --no-editable

FROM base AS runtime
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends poppler-utils=25.03.0-5+deb13u4
COPY --from=build /app/.venv /app/.venv
ARG VERSION=3.0.0
ARG VCS_REF=0000000000000000000000000000000000000000
ARG BUILD_DATE=unknown
ARG SOURCE_URL=https://github.com/benjamin-di/accounts-library-oss
ENV AL_BUILD_REVISION="${VCS_REF}"
LABEL org.opencontainers.image.title="accounts-library" \
      org.opencontainers.image.description="Primary-source accounts document library, WebUI, and scoped MCP" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}"
USER 1000:1000
VOLUME /data
HEALTHCHECK --interval=60s --timeout=10s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).read()"]
ENTRYPOINT ["accounts-library"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
