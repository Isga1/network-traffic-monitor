"""Layer quotas, disk watermarks and validated storage requests."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

GIB = 1024**3
MIB = 1024**2
DISK_MIN_FREE = 256 * MIB
DISK_MIN_PERCENT = 15
DISK_RESUME_PERCENT = 18
STORAGE_PAUSES = ("metadata_pressure", "disk_watermark", "storage_pressure")


class StoragePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw_quota_bytes: int = Field(default=2 * GIB, ge=1, le=5 * GIB)
    full_hours: int = Field(default=24, ge=1, le=168)
    truncated_days: int = Field(default=7, ge=1, le=30)
    truncate_bytes: int = Field(default=256, ge=64, le=2048)
    flow_days: int | None = Field(default=None, ge=1, le=365)
    metadata_days: int = Field(default=30, ge=1, le=90)
    flow_soft_quota_percent: int = Field(default=25, ge=5, le=95)
    metadata_quota_bytes: int = Field(default=512 * MIB, ge=MIB, le=2 * GIB)
    seconds_days: int = Field(default=7, ge=1, le=30)
    minutes_days: int = Field(default=30, ge=1, le=90)
    hours_days: int = Field(default=365, ge=1, le=365)

    @model_validator(mode="after")
    def ordered(self):
        if (
            self.full_hours > self.truncated_days * 24
            or self.truncated_days > self.metadata_days
        ):
            raise ValueError("完整、截断与元数据保留目标必须按层递增")
        if self.flow_days is not None and self.flow_days < self.metadata_days:
            raise ValueError("会话留存不能短于逐包索引留存")
        if not self.seconds_days <= self.minutes_days <= self.hours_days:
            raise ValueError("秒、分、小时保留目标必须按层递增")
        return self


class StoragePolicyUpdate(StoragePolicy):
    raw_quota_bytes: int = Field(default=2 * GIB, ge=131072, le=5 * GIB)


class StorageMaintenanceRequest(BaseModel):
    request_id: UUID | None = None
    preview_id: UUID | None = None


class MetadataCleanup(BaseModel):
    model_config = ConfigDict(extra="forbid")
    layer: Literal["packets", "flows"]
    mode: Literal["before", "target", "all"]
    before: datetime | None = None
    target_bytes: int | None = Field(default=None, ge=0, le=2 * GIB)

    @model_validator(mode="after")
    def selection(self):
        if self.mode == "before":
            if self.before is None or self.before.utcoffset() is None or self.target_bytes is not None:
                raise ValueError("请指定带时区的时间截止点")
        elif self.before is not None or (self.mode == "target") != (self.target_bytes is not None):
            raise ValueError("请指定目标用量或显式选择全量")
        return self
