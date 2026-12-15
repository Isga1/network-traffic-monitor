# syntax=docker/dockerfile:1
# Release builds select verified. Local source builds need amd64 + arm64 binfmt.
ARG PANEL_SOURCE=source
FROM --platform=$BUILDPLATFORM node:24-alpine AS frontend
WORKDIR /build
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
COPY VERSION /VERSION
RUN npm run build

FROM scratch AS inputs
COPY requirements.txt VERSION /
COPY backend /backend
COPY scripts /scripts
COPY <<'BUILD' /build.sh
set -eu
apt-get update -qq
apt-get install -y --no-install-recommends binutils libpython3.11 python3-venv ca-certificates
python3 -m venv /venv
/venv/bin/pip install -r requirements.txt pyinstaller==6.19.0
/venv/bin/python scripts/build-onefile.py agent
BUILD

FROM --platform=linux/amd64 debian:bookworm-slim AS x86
WORKDIR /build
COPY --from=inputs / .
RUN sh build.sh
FROM --platform=linux/arm64 debian:bookworm-slim AS arm
WORKDIR /build
COPY --from=inputs / .
RUN sh build.sh
FROM debian:bookworm-slim AS source
WORKDIR /build
COPY --from=inputs / .
COPY --from=x86 /build/dist/monitor-agent-linux-amd64 agents/
COPY --from=arm /build/dist/monitor-agent-linux-arm64 agents/
COPY --from=x86 /build/dist/agent-build-amd64.json agents/
COPY --from=arm /build/dist/agent-build-arm64.json agents/
COPY --from=frontend /build/dist frontend/dist
RUN sh build.sh && /venv/bin/python scripts/build-onefile.py panel --resources agents
FROM scratch AS verified
COPY binaries/ /build/dist/
FROM ${PANEL_SOURCE} AS selected

FROM debian:bookworm-slim
ARG TARGETARCH
ENV MONITOR_HOST=0.0.0.0 MONITOR_PORT=8000 MONITOR_DATA_DIR=/app/data
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home monitor \
    && install -d -o monitor -g monitor /app/data
COPY --from=selected --chmod=0755 /build/dist/monitor-panel-linux-${TARGETARCH} /usr/local/bin/monitor-panel
WORKDIR /app
USER monitor
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
    CMD curl -fsS http://127.0.0.1:8000/api/v1/auth/status | grep -Eq '"configured":[ ]*true'
CMD ["/usr/local/bin/monitor-panel"]
