from uuid import UUID

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field

from .capture import capture_interfaces, job_summary
from ..http_utils import APIError


class StartCapture(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    request_id: UUID
    interface: str = Field(min_length=1, max_length=512)
    profile: str = Field(default="all", min_length=1, max_length=64)
    duration_seconds: int = Field(default=60, ge=1)
    max_bytes: int | None = Field(default=None, ge=131072)
    local_ips: list[str] | None = Field(default=None, max_length=64)
    source_label: str = Field(default="", max_length=120)


def create_capture_router(app):
    router = APIRouter(prefix="/api/v1/capture", tags=["Agent 采集"])

    @router.get("/interfaces")
    def interfaces():
        settings = app.state.settings
        return {"items": capture_interfaces(settings), "adaptive_summary": True,
                "profiles": [{"name": name, "filter": bpf} for name, bpf in settings.capture_profiles.items()],
                "limits": {"duration_seconds": settings.capture_max_seconds, "max_bytes": settings.capture_max_bytes}}

    @router.post("/jobs", status_code=202)
    def start(body: StartCapture):
        return app.state.capture.create(body)

    @router.get("/jobs")
    def list_jobs(limit: int = Query(20, ge=1, le=200), offset: int = Query(0, ge=0)):
        with app.state.database.connect() as connection:
            total = connection.execute("SELECT COUNT(*) FROM capture_jobs").fetchone()[0]
            rows = connection.execute("SELECT * FROM capture_jobs ORDER BY created_at DESC, id LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        return {"items": [job_summary(row) for row in rows], "total": total, "limit": limit, "offset": offset}

    @router.get("/jobs/{job_id}")
    def get_job(job_id: str):
        return job_summary(app.state.capture.get(job_id))

    @router.post("/jobs/{job_id}/stop")
    def stop(job_id: str):
        return app.state.capture.stop(job_id)

    return router
