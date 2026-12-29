"""Storage policy, capacity and maintenance endpoints."""

from uuid import UUID

from fastapi import APIRouter, Request

from ..analysis.query import run_analysis
from .policy import MetadataCleanup, StorageMaintenanceRequest, StoragePolicyUpdate


def create_storage_router(app):
    router = APIRouter(prefix="/api/v1/storage", tags=["存储策略"])

    @router.get("")
    async def storage_status(request: Request):
        return await run_analysis(
            request, lambda cancelled, timing: timing.response(app.state.storage.status(timing, cancelled)),
        )

    @router.put("")
    def storage_update(body: StoragePolicyUpdate):
        return app.state.storage.update_policy(body)

    @router.post("/maintenance", status_code=202)
    def storage_cleanup(body: StorageMaintenanceRequest | None = None):
        return app.state.storage.start_maintenance(body.request_id, body.preview_id) if body else app.state.storage.start_maintenance()

    @router.post("/metadata/preview")
    def storage_metadata_preview(body: MetadataCleanup):
        return app.state.storage.preview_metadata_cleanup(body)

    @router.post("/maintenance/{task_id}/cancel")
    def storage_metadata_cancel(task_id: UUID):
        return app.state.storage.cancel_metadata_cleanup(task_id)

    @router.get("/maintenance/{task_id}")
    def storage_maintenance_status(task_id: UUID):
        return app.state.storage.maintenance_status(task_id)

    return router
