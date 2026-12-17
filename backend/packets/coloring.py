"""Persistent, structured coloring rules for the Panel packet list."""

import ipaddress
import json
from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..http_utils import APIError
from ..models import Direction

Flag = Literal["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"]
MAX_RULES = 24


class Conditions(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    protocol: str | None = Field(None, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    source_ip: str | None = Field(None, max_length=45)
    destination_ip: str | None = Field(None, max_length=45)
    source_port: int | None = Field(None, ge=0, le=65535, strict=True)
    destination_port: int | None = Field(None, ge=0, le=65535, strict=True)
    direction: Direction | None = None
    min_length: int | None = Field(None, ge=0, le=2**32 - 1, strict=True)
    max_length: int | None = Field(None, ge=0, le=2**32 - 1, strict=True)
    tcp_flags: list[Flag] = Field(default_factory=list, max_length=8)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def exact_address(cls, value):
        if value is None:
            return value
        if "%" in value:
            raise ValueError("请填写不含区域标识的 IPv4 或 IPv6 地址")
        return str(ipaddress.ip_address(value))

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, value):
        return value.lower() if value else value

    @field_validator("tcp_flags")
    @classmethod
    def unique_flags(cls, values):
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def valid_range(self):
        if self.min_length is not None and self.max_length is not None and self.min_length > self.max_length:
            raise ValueError("最小帧长不得大于最大帧长")
        values = self.model_dump(exclude={"tcp_flags"}, exclude_none=True)
        if not values and not self.tcp_flags:
            raise ValueError("请至少设置一个着色条件")
        return self


class ColorRule(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=60)
    color: str = Field(pattern=r"^#[A-Fa-f0-9]{6}$")
    enabled: bool = Field(default=True, strict=True)
    conditions: Conditions


class ColorSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = Field(default=True, strict=True)
    rules: list[ColorRule] = Field(default_factory=list, max_length=MAX_RULES)
    revision: int = Field(ge=0, strict=True)


def create_coloring_router(database):
    router = APIRouter(prefix="/api/v1/packet-coloring", tags=["报文着色"])

    @router.get("", response_model=ColorSettings)
    def get():
        with database.connect() as connection:
            row = connection.execute("SELECT configuration,revision FROM packet_coloring WHERE id=1").fetchone()
        return ColorSettings(revision=0) if row is None else {**json.loads(row["configuration"]), "revision": row["revision"]}

    @router.put("", response_model=ColorSettings)
    def put(body: ColorSettings):
        with database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT revision FROM packet_coloring WHERE id=1").fetchone()
            revision = row["revision"] if row else 0
            if revision != body.revision:
                raise APIError(409, "COLORING_REVISION_CONFLICT", "着色规则已被更新，请重新打开编辑器")
            connection.execute(
                "INSERT INTO packet_coloring VALUES (1,?,?) "
                "ON CONFLICT(id) DO UPDATE SET configuration=excluded.configuration,revision=excluded.revision",
                (body.model_dump_json(exclude={"revision"}), revision + 1),
            )
        return body.model_copy(update={"revision": revision + 1})

    return router
