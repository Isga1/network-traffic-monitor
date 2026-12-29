# syntax=docker/dockerfile:1
# Release builds select verified. Source builds compile only the target Panel.
ARG PANEL_SOURCE=source
FROM --platform=$BUILDPLATFORM node:24-alpine AS frontend
WORKDIR /build
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
COPY VERSION /VERSION
RUN npm run build

FROM debian:bookworm-slim AS source
WORKDIR /build
COPY requirements.txt VERSION ./
COPY backend ./backend
COPY scripts ./scripts
COPY --from=frontend /build/dist frontend/dist
RUN apt-get update -qq \
    && apt-get install -y --no-install-recommends binutils libpython3.11 python3-venv ca-certificates \
    && python3 -m venv /venv \
    && /venv/bin/pip install -r requirements.txt pyinstaller==6.19.0 \
    && /venv/bin/python scripts/build/build-onefile.py panel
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
