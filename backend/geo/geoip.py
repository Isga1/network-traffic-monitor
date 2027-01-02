"""Panel-side enrichment from locally installed DB-IP Lite MMDB files."""

import io
import ipaddress
import logging
import os
import re
import stat
import threading
from functools import lru_cache
from pathlib import Path
from typing import Literal

import maxminddb
from fastapi import APIRouter, Request
from maxminddb.errors import InvalidDatabaseError

from ..http_utils import utc

logger = logging.getLogger(__name__)
MAX_DATASET_BYTES = 64 * 1024**2
PRODUCTS = {"country": "DBIP-Country-Lite", "asn": "DBIP-ASN-Lite"}
LOOKUP_ERRORS = (OSError, InvalidDatabaseError, ValueError, TypeError, IndexError, OverflowError, RecursionError)
PRIVATE_RANGES = tuple(ipaddress.ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
SHARED_RANGE = ipaddress.ip_network("100.64.0.0/10")


def address_kind(address):
    if address.is_unspecified:
        return "unspecified"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link_local"
    if address.is_multicast:
        return "multicast"
    if any(address in network for network in PRIVATE_RANGES):
        return "private"
    if address in SHARED_RANGE:
        return "shared"
    if address.is_reserved or getattr(address, "is_site_local", False) or not address.is_global:
        return "reserved"
    return "public"


def file_signature(info):
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size


class LocalDataset:
    def __init__(self, path, product):
        self.path = Path(os.path.expanduser(path)) if path else None
        self.product = product
        self.signature = None
        self.reader = None
        self.state = "unavailable" if path else "disabled"
        self.version = None
        self.updated_at = None

    def refresh(self):
        if not self.path:
            return False
        try:
            info = self.path.stat()
        except OSError:
            self.signature = None
            self.state = "stale" if self.reader is not None else "unavailable"
            return False
        signature = file_signature(info)
        if signature == self.signature:
            return False
        self.signature = signature
        candidate = None
        try:
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_DATASET_BYTES:
                raise ValueError("Invalid DB-IP file size or type")
            with self.path.open("rb") as source:
                data = source.read(MAX_DATASET_BYTES + 1)
                if len(data) != info.st_size or file_signature(os.fstat(source.fileno())) != signature:
                    self.signature = None
                    raise ValueError("DB-IP file changed during load")
            with io.BytesIO(data) as source:
                candidate = maxminddb.open_database(source, maxminddb.Mode.FD)
            metadata = candidate.metadata()
            if metadata.database_type.split(" (")[0] != self.product or metadata.ip_version not in (4, 6):
                raise ValueError("Unexpected DB-IP dataset")
            updated_at = utc(metadata.build_epoch)
        except LOOKUP_ERRORS + (AttributeError, KeyError) as error:
            if candidate is not None:
                candidate.close()
            self.state = "stale" if self.reader is not None else "unavailable"
            logger.warning("%s database unavailable (%s)", self.product, type(error).__name__)
            return False
        if self.reader is not None:
            self.reader.close()
        self.reader, self.updated_at = candidate, updated_at
        self.version = updated_at[:7]
        self.state = "ready"
        return True

    def data_for(self, address):
        if self.reader is None:
            return {}
        try:
            record = self.reader.get(address)
            return record if isinstance(record, dict) else {}
        except LOOKUP_ERRORS:
            return {}

    def status(self):
        return {"state": self.state, "version": self.version, "updated_at": self.updated_at}


class IPEnricher:
    def __init__(self, country=None, asn=None):
        self.country = LocalDataset(country, PRODUCTS["country"])
        self.asn = LocalDataset(asn, PRODUCTS["asn"])
        self.enabled = bool(country or asn)
        self.lock = threading.Lock()
        self.cached = lru_cache(maxsize=4096)(self.lookup)

    def lookup(self, address):
        kind = address_kind(address)
        if kind != "public":
            return {"kind": kind}
        result = {}
        country = self.country.data_for(address).get("country")
        if isinstance(country, dict):
            code, names = country.get("iso_code"), country.get("names")
            if isinstance(code, str) and re.fullmatch(r"[A-Z]{2}", code):
                result["country_code"] = code
                if isinstance(names, dict):
                    name = names.get("zh-CN") or names.get("en")
                    if isinstance(name, str) and name:
                        result["country_name"] = name[:100]
        network = self.asn.data_for(address)
        number = network.get("autonomous_system_number")
        if type(number) is int and 0 < number <= 2**32 - 1:
            result["asn"] = number
            organization = network.get("autonomous_system_organization")
            if isinstance(organization, str) and organization:
                result["organization"] = organization[:200]
        return {"kind": "public" if result else "unknown", **result}

    def batch(self, addresses=()):
        with self.lock:
            country_changed = self.country.refresh()
            asn_changed = self.asn.refresh()
            if country_changed or asn_changed:
                self.cached.cache_clear()
            locations = {}
            for value in set(addresses):
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    continue
                mapped = getattr(address, "ipv4_mapped", None)
                locations[value] = self.cached(mapped or address)
            return locations, {"country": self.country.status(), "asn": self.asn.status()}


def create_geoip_router(enricher):
    import asyncio
    from starlette.concurrency import run_in_threadpool
    from . import update as geoip_update
    from ..http_utils import APIError

    router = APIRouter(prefix="/api/v1/geoip", tags=["本地 IP 地理信息"])
    update_lock = asyncio.Lock()
    updates = {}

    @router.get("/status")
    def status():
        _, status = enricher.batch()
        return {kind: {**value, **({"update": updates[kind]} if kind in updates else {})} for kind, value in status.items()}

    async def change(request, kind, remote):
        from datetime import datetime, timezone
        dataset = getattr(enricher, kind)
        if dataset.path is None:
            raise APIError(409, "GEOIP_NOT_CONFIGURED", "请先在 Panel 配置数据库路径")
        if update_lock.locked():
            raise APIError(409, "GEOIP_UPDATE_RUNNING", "已有 GeoIP 更新正在进行")
        async with update_lock:
            updates[kind] = {"state": "updating"}
            try:
                if remote:
                    result = await run_in_threadpool(geoip_update.update, kind, dataset.path)
                else:
                    checksum = request.headers.get("x-mmdb-sha256")
                    if checksum and not re.fullmatch(r"[0-9a-fA-F]{64}", checksum):
                        raise ValueError("Incorrect SHA-256 format")
                    body = bytearray()
                    import anyio
                    with anyio.fail_after(120):
                        async for chunk in request.stream():
                            if len(body) + len(chunk) > MAX_DATASET_BYTES:
                                raise ValueError("MMDB file exceeds the size limit")
                            body.extend(chunk)
                    result = await run_in_threadpool(geoip_update.install, kind, dataset.path, bytes(body), sha256=checksum)
                await run_in_threadpool(enricher.batch)
            except Exception as error:
                updates[kind] = {"state": "failed", "at": datetime.now(timezone.utc).isoformat(),
                                 "reason": type(error).__name__}
                raise APIError(422, "GEOIP_UPDATE_FAILED", "更新失败，请核对来源、校验值、数据库类型和目录权限") from None
            updates[kind] = {"state": "completed", "at": datetime.now(timezone.utc).isoformat(), **result}
            return updates[kind]

    @router.post("/{kind}/update")
    async def update(request: Request, kind: Literal["country", "asn"]):
        return await change(request, kind, True)

    @router.post("/{kind}/import")
    async def import_mmdb(request: Request, kind: Literal["country", "asn"]):
        return await change(request, kind, False)

    return router
