"""Panel-owned annotations for canonical IP addresses."""

import json
import time
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from ..http_utils import APIError, normalize_ip, utc

Trust = Literal["neutral", "trusted", "watch"]
BOOK_LIMIT = 200


def exact_ip(address):
    if "%" in address:
        raise APIError(422, "INVALID_IP", "地址簿使用规范化 IPv4 或 IPv6 地址")
    return normalize_ip(address)


class BookEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    address: str = Field(min_length=1, max_length=45)
    node_id: UUID | None = None
    note: str = Field("", max_length=500)
    labels: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=24)]] = Field(default_factory=list, max_length=8)
    trust: Trust = "neutral"


def note_summary(row):
    return {
        "address": row["address"], "node_id": row["node_scope"] or None, "note": row["note"],
        "labels": json.loads(row["labels"]), "trust": row["trust"], "updated_at": utc(row["updated_at"]),
    }


def address_notes(connection, node_id=None, addresses=None):
    scope = str(node_id) if node_id else ""
    sql = "SELECT * FROM address_book WHERE node_scope IN ('',?)"
    arguments = [scope]
    if addresses is not None:
        unique = sorted(set(address for address in addresses if address))
        if not unique:
            return {}
        sql += f" AND address IN ({','.join('?' for _ in unique)})"
        arguments.extend(unique)
    return {row["address"]: note_summary(row) for row in connection.execute(sql + " ORDER BY node_scope", arguments)}


def annotate_page(connection, page, fields, node_id=None, geoip=None):
    addresses = {row[field] for row in page["items"] for field in fields if row.get(field)}
    notes = address_notes(connection, node_id, addresses)
    locations = {}
    if geoip is not None and geoip.enabled:
        locations, page["geoip_status"] = geoip.batch(addresses)
    if notes or locations:
        for row in page["items"]:
            annotation = {row[field]: notes[row[field]] for field in fields if row.get(field) in notes}
            if annotation:
                row["address_notes"] = annotation
            geography = {row[field]: locations[row[field]] for field in fields if row.get(field) in locations}
            if geography:
                row["address_geo"] = geography
    return page


def trust_filter(connection, node_id, trust):
    if trust is None:
        return None
    notes = address_notes(connection, node_id)
    return {
        "mode": "exclude" if trust == "neutral" else "include",
        "addresses": sorted(
            ip for ip, entry in notes.items()
            if (entry["trust"] != "neutral" if trust == "neutral" else entry["trust"] == trust)
        ),
    }


def create_book_router(database):
    router = APIRouter(prefix="/api/v1/address-book", tags=["IP 地址簿"])

    def scope(connection, node_id):
        if node_id and not connection.execute("SELECT 1 FROM nodes WHERE id=?", (str(node_id),)).fetchone():
            raise APIError(404, "NODE_NOT_FOUND", "未找到地址簿适用节点")
        return str(node_id) if node_id else ""

    @router.get("")
    def get(address: str = Query(max_length=45), node_id: UUID | None = None):
        key = exact_ip(address.strip())
        with database.read() as c:
            selected = scope(c, node_id)
            rows = {r["node_scope"]: note_summary(r) for r in c.execute(
                "SELECT * FROM address_book WHERE address=? AND node_scope IN ('',?)", (key, selected),
            )}
        return {"address": key, "global": rows.get(""), "node": rows.get(selected) if selected else None}

    @router.put("")
    def put(body: BookEntry):
        address = exact_ip(body.address)
        with database.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            selected = scope(c, body.node_id)
            existing = c.execute("SELECT 1 FROM address_book WHERE node_scope=? AND address=?", (selected, address)).fetchone()
            if not existing and c.execute("SELECT COUNT(*) FROM address_book WHERE node_scope=?", (selected,)).fetchone()[0] >= BOOK_LIMIT:
                raise APIError(409, "ADDRESS_BOOK_LIMIT", "该范围最多保存 200 个地址")
            c.execute("""
                INSERT INTO address_book VALUES (?,?,?,?,?,?)
                ON CONFLICT(node_scope,address) DO UPDATE SET note=excluded.note,labels=excluded.labels,
                    trust=excluded.trust,updated_at=excluded.updated_at
            """, (selected, address, body.note, json.dumps(list(dict.fromkeys(body.labels)), ensure_ascii=False), body.trust, time.time()))
            return note_summary(c.execute("SELECT * FROM address_book WHERE node_scope=? AND address=?", (selected, address)).fetchone())

    @router.delete("")
    def delete(address: str = Query(max_length=45), node_id: UUID | None = None):
        key = exact_ip(address.strip())
        with database.connect() as c:
            selected = scope(c, node_id)
            c.execute("DELETE FROM address_book WHERE node_scope=? AND address=?", (selected, key))
        return {"deleted": True}

    return router
