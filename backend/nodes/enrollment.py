"""Short-lived one-use bootstrap and durable Agent credential rotation."""

import asyncio
import hashlib
import hmac
import json
import secrets
import time
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field, HttpUrl

from .. import VERSION
from ..http_utils import APIError, utc


class EnrollmentBody(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=80)
    transport: Literal["http", "wss"] = "http"
    local: bool = False


class ExchangeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enrollment_token: str = Field(min_length=24, max_length=128)
    base_url: HttpUrl | None = None


class IdentityBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    node_id: UUID
    origin: str = Field(max_length=512)
    nonce: str = Field(pattern=r"^[0-9a-f]{64}$")


def identity_proof(token, node_id, origin, nonce):
    message = f"monitor-panel-reconfigure-v1\n{node_id}\n{origin}\n{nonce}"
    return hmac.digest(token.encode(), message.encode(), "sha256").hex()


class RotateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rotation_id: UUID
    token: str = Field(min_length=32, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")


def create_enrollment_router(app):
    router = APIRouter(prefix="/api/v1", tags=["Agent 注册与凭据"])
    database, settings = app.state.database, app.state.settings
    if settings.mode == "agent":

        @router.post("/credentials/rotate")
        def rotate_agent(body: RotateBody):
            with database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                old = connection.execute(
                    "SELECT token FROM credential_rotations WHERE id=?",
                    (str(body.rotation_id),),
                ).fetchone()
                if old and old[0] != body.token:
                    raise APIError(409, "ROTATION_CONFLICT", "轮换标识已用于其他凭据")
                if not old:
                    connection.execute(
                        "INSERT INTO credential_rotations VALUES (?,NULL,?,'completed',?)",
                        (str(body.rotation_id), body.token, time.time()),
                    )
                    connection.execute(
                        "INSERT OR REPLACE INTO agent_credentials VALUES (1,?,?)",
                        (body.token, time.time()),
                    )
            return {"rotated": True, "rotation_id": str(body.rotation_id)}

        return router

    from .gateway import node_url, node_summary

    @router.post("/enrollments", status_code=201)
    def enrollment(body: EnrollmentBody):
        info = None
        if body.local and body.transport != "wss":
            raise APIError(422, "INVALID_LOCAL_TRANSPORT", "本机注册仅支持主动连接")
        if body.transport == "wss":
            from .releases import release_info, install_command

            info = release_info(settings)
            install_command(
                settings, info, local=body.local
            )  # Validate deployment before issuing a token.
        token = secrets.token_urlsafe(32)
        now = time.time()
        enrollment_id = str(uuid4())
        with database.connect() as connection:
            connection.execute(
                "DELETE FROM enrollment_tokens WHERE expires_at<?", (now - 86400,)
            )
            if (
                connection.execute(
                    "SELECT COUNT(*) FROM enrollment_tokens WHERE expires_at>? AND used_at IS NULL",
                    (now,),
                ).fetchone()[0]
                >= 50
            ):
                raise APIError(
                    409, "ENROLLMENT_LIMIT", "未消费注册凭据过多，请等待过期"
                )
            connection.execute(
                "INSERT INTO enrollment_tokens (id,token_hash,name,created_at,expires_at,transport,local_only) VALUES (?,?,?,?,?,?,?)",
                (
                    enrollment_id,
                    hashlib.sha256(token.encode()).hexdigest(),
                    body.name,
                    now,
                    now + 600,
                    body.transport,
                    int(body.local),
                ),
            )
        return {
            "enrollment_id": enrollment_id,
            "enrollment_token": token,
            "expires_at": utc(now + 600),
            "one_time": True,
            **(
                {
                    "install_command": install_command(settings, info, token, local=body.local),
                    "version": info["version"],
                }
                if info
                else {}
            ),
        }

    @router.post("/enrollments/exchange", status_code=201)
    def exchange(body: ExchangeBody, request: Request):
        now = time.time()
        agent_token = secrets.token_urlsafe(48)
        node_id = str(uuid4())
        with database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM enrollment_tokens WHERE token_hash=?",
                (hashlib.sha256(body.enrollment_token.encode()).hexdigest(),),
            ).fetchone()
            if not row or row["expires_at"] <= now or row["used_at"] is not None:
                raise APIError(
                    401,
                    "ENROLLMENT_INVALID",
                    "注册凭据无效、已使用或已过期，请生成新的凭据",
                )
            if row["local_only"]:
                from ..panel_auth import loopback
                from urllib.parse import urlsplit
                expected = urlsplit(settings.panel_local_url).netloc
                if (not expected or not loopback(request.scope) or request.headers.get("host") != expected
                        or any(h in request.headers for h in ("forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"))):
                    raise APIError(403, "LOCAL_ENROLLMENT_REQUIRED", "此凭据只能经 Panel 本机回环地址兑换")
            if row["transport"] == "wss":
                address = "wss://channel/" + node_id
            elif body.base_url:
                address = node_url(body.base_url, settings)
            else:
                raise APIError(422, "NODE_URL_REQUIRED", "HTTP 节点需要管理地址")
            if connection.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] >= 50:
                raise APIError(409, "NODE_LIMIT_EXCEEDED", "最多登记 50 个节点")
            if connection.execute(
                "SELECT 1 FROM nodes WHERE base_url=?", (address,)
            ).fetchone():
                raise APIError(409, "NODE_EXISTS", "该节点地址已登记")
            connection.execute(
                "INSERT INTO nodes (id,name,base_url,token,created_at,transport,installation_status) VALUES (?,?,?,?,?,?,?)",
                (
                    node_id,
                    row["name"],
                    address,
                    agent_token,
                    now,
                    row["transport"],
                    "enrolled",
                ),
            )
            connection.execute(
                "UPDATE enrollment_tokens SET used_at=?,node_id=? WHERE id=?",
                (now, node_id, row["id"]),
            )
        # This is the bootstrap client, not a browser node-management response.
        return {
            "node_id": node_id,
            "agent_token": agent_token,
            "version": VERSION,
            "transport": row["transport"],
        }

    @router.post("/enrollments/identity")
    def panel_identity(body: IdentityBody):
        valid_origin = body.origin and body.origin in (settings.panel_public_url, settings.panel_agent_url, settings.panel_local_url)
        with database.read() as c:
            node = c.execute("SELECT token FROM nodes WHERE id=? AND transport='wss'", (str(body.node_id),)).fetchone()
        if not valid_origin or not node:
            raise APIError(403, "IDENTITY_NOT_AVAILABLE", "目标地址或节点身份无法验证")
        return {"proof": identity_proof(node[0], body.node_id, body.origin, body.nonce)}

    @router.get("/enrollments/{enrollment_id}")
    def enrollment_status(enrollment_id: UUID):
        with database.read() as c:
            row = c.execute("""SELECT e.expires_at,e.used_at,e.node_id,n.installation_status,n.name
                FROM enrollment_tokens e LEFT JOIN nodes n ON n.id=e.node_id WHERE e.id=?""",
                            (str(enrollment_id),)).fetchone()
        if not row:
            raise APIError(404, "ENROLLMENT_NOT_FOUND", "未找到该注册凭据")
        state = (row["installation_status"] or ("removed" if row["used_at"]
                 else "expired" if row["expires_at"] <= time.time() else "pending"))
        return {"state": state, "node_id": row["node_id"], "name": row["name"],
                "expires_at": utc(row["expires_at"])}

    @router.delete("/enrollments/{enrollment_id}")
    def revoke_enrollment(enrollment_id: UUID):
        with database.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT node_id FROM enrollment_tokens WHERE id=?", (str(enrollment_id),)).fetchone()
            if not row:
                return {"revoked": True}
            if row["node_id"] and not c.execute("""DELETE FROM nodes WHERE id=? AND transport='wss'
                    AND installation_status='enrolled'""", (row["node_id"],)).rowcount:
                raise APIError(409, "NODE_ALREADY_CONNECTED", "仅可清理从未连接的主动注册节点")
            c.execute("DELETE FROM enrollment_tokens WHERE id=?", (str(enrollment_id),))
        return {"revoked": True}

    rotation_locks = {}

    @router.post("/nodes/{node_id}/credentials/rotate")
    async def rotate_node(node_id: UUID):
        node_id = str(node_id)
        async with rotation_locks.setdefault(node_id, asyncio.Lock()):
            node = app.state.gateway.get(node_id)
            with database.connect() as connection:
                pending = connection.execute(
                    "SELECT * FROM credential_rotations WHERE node_id=? AND state='pending' ORDER BY created_at LIMIT 1",
                    (node_id,),
                ).fetchone()
                if not pending:
                    rotation_id = str(uuid4())
                    token = secrets.token_urlsafe(48)
                    connection.execute(
                        "INSERT INTO credential_rotations VALUES (?,?,?,'pending',?)",
                        (rotation_id, node_id, token, time.time()),
                    )
                else:
                    rotation_id, token = pending["id"], pending["token"]
            try:
                response = await app.state.gateway.request(
                    node,
                    "POST",
                    "/credentials/rotate",
                    body={"rotation_id": rotation_id, "token": token},
                )
                if response.status_code != 200:
                    raise APIError(
                        502, "ROTATION_FAILED", "Agent 拒绝凭据轮换，待完成记录已保留"
                    )
            except APIError:
                # A timeout may occur after the Agent committed. Verify with the
                # journaled new credential before changing the panel's token.
                candidate = {**dict(node), "token": token}
                response = await app.state.gateway.request(
                    candidate, "GET", "/health", quick=True
                )
                if response.status_code != 200:
                    raise APIError(
                        502, "ROTATION_PENDING", "轮换状态待核实，请重试同一节点的轮换"
                    )
            with database.connect() as connection:
                connection.execute(
                    "UPDATE nodes SET token=? WHERE id=?", (token, node_id)
                )
                connection.execute(
                    "UPDATE credential_rotations SET state='completed' WHERE id=?",
                    (rotation_id,),
                )
            if node["transport"] == "wss":
                await app.state.links.disconnect(node_id)
                for _ in range(50):
                    await asyncio.sleep(0.1)
                    if node_id in app.state.links.connections:
                        break
            await app.state.gateway.probe(app.state.gateway.get(node_id))
        return {
            "rotated": True,
            "rotation_id": rotation_id,
            "node": node_summary(app.state.gateway.get(node_id)),
        }

    return router
