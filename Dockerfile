FROM --platform=$BUILDPLATFORM node:24-alpine AS frontend
WORKDIR /build
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
COPY VERSION /VERSION
RUN npm run build

FROM python:3.12-slim
ARG DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 MONITOR_DATA_DIR=/app/data
RUN apt-get update \
    && apt-get install -y --no-install-recommends tshark \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY VERSION ./VERSION
COPY backend ./backend
COPY scripts/build-agent-release.py scripts/deployment.py scripts/install-agent.sh scripts/bootstrap-agent.sh scripts/uninstall-agent.sh scripts/monitor-agent.service ./scripts/
RUN python scripts/build-agent-release.py --output /app/artifacts/releases
COPY --from=frontend /build/dist ./frontend/dist
RUN useradd --uid 10001 --create-home monitor \
    && mkdir -p /app/data \
    && chown monitor:monitor /app/data
USER monitor
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s \
    CMD python -c "import json,urllib.request; assert json.load(urllib.request.urlopen('http://127.0.0.1:8000/api/v1/auth/status'))['configured']"
CMD ["python", "-m", "uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--timeout-graceful-shutdown", "330", "--ws-max-size", "33570816"]
