"""Bounded, correlated RPC over one outbound machine-authenticated WebSocket."""

import asyncio
import hashlib
import hmac
import json
import re
import struct
import time
from contextlib import suppress
from uuid import UUID, uuid4

import httpx
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from .. import VERSION
from ..analysis.query import monitor_query
from ..http_utils import APIError

MAX_BODY = 32 * 1024**2
ID = r"[0-9a-fA-F-]{36}"
RULES = {
    "GET": [
        r"/health",
        r"/storage",
        rf"/storage/maintenance/{ID}",
        r"/history",
        r"/capture/(interfaces|jobs)",
        rf"/capture/jobs/{ID}",
        r"/monitor/interface-traffic",
        r"/monitor/jobs",
        rf"/monitor/jobs/{ID}(/(segments|traffic|summary-samples))?",
        r"/alert-rules",
        r"/detection/rules",
        r"/detection/presets",
        rf"/captures(/{ID}(/(flows|traffic|packets|alerts|insights|events))?)?",
        rf"/captures/{ID}/packets/[1-9][0-9]*(/bytes)?",
        rf"/analysis/monitors/{ID}(/(packets|flows|traffic|insights|alerts|coverage|events))?",
    ],
    "POST": [
        r"/captures/(batch|export)",
        rf"/captures/{ID}/packets/export",
        rf"/analysis/monitors/{ID}/packets/export",
        rf"/captures/{ID}/ips/query",
        rf"/analysis/monitors/{ID}/ips/query",
        r"/capture/jobs",
        rf"/capture/jobs/{ID}/stop",
        r"/monitor/jobs",
        rf"/monitor/jobs/{ID}/(pause|resume|stop)",
        r"/storage/maintenance",
        r"/storage/metadata/preview",
        rf"/storage/maintenance/{ID}/cancel",
        r"/alert-rules",
        r"/detection/rules",
        r"/detection/presets/(public|web|enterprise)",
        rf"/captures/{ID}/alerts/evaluate",
        rf"/captures/{ID}/events/evaluate",
        rf"/analysis/monitors/{ID}/events/evaluate",
        r"/credentials/rotate",
    ],
    "PUT": [r"/storage", rf"/alert-rules/{ID}", rf"/monitor/jobs/{ID}/recovery", rf"/detection/rules/{ID}"],
    "DELETE": [rf"/captures/{ID}(/raw)?", rf"/alert-rules/{ID}", rf"/detection/rules/{ID}"],
}


def allowed(method, path):
    return any(re.fullmatch(pattern, path) for pattern in RULES.get(method, ()))


def cancellable_query(method, path):
    return monitor_query(method, path) or (method == "GET" and path == "/storage")


def encode_response(request_id, response):
    content = response.content
    if len(content) > MAX_BODY:
        raise APIError(502, "NODE_RESPONSE_TOO_LARGE", "节点响应超过 32 MiB")
    headers = {
        k: v
        for k, v in response.headers.items()
        if k.lower()
        in (
            "content-type",
            "content-disposition",
            "cache-control",
            "server-timing",
            "x-packet-id",
            "x-frame-length",
            "x-captured-length",
            "x-packet-source",
        )
    }
    head = json.dumps(
        {"id": request_id, "status": response.status_code, "headers": headers},
        separators=(",", ":"),
    ).encode()
    return struct.pack("!I", len(head)) + head + content


def decode_response(data):
    if len(data) < 4 or len(data) > MAX_BODY + 16384:
        raise ValueError("Invalid response size")
    length = struct.unpack("!I", data[:4])[0]
    if not 0 < length <= 8192 or 4 + length > len(data):
        raise ValueError("Invalid response header")
    header = json.loads(data[4 : 4 + length])
    UUID(header["id"])
    if not 100 <= int(header["status"]) <= 599:
        raise ValueError("Invalid response status")
    return header["id"], httpx.Response(
        header["status"], headers=header.get("headers", {}), content=data[4 + length :]
    )


class RPCPeer:
    def __init__(self, send_text, send_bytes, handler):
        self.send_text, self.send_bytes, self.handler = send_text, send_bytes, handler
        self.pending = {}
        self.tasks = set()
        self.analysis_tasks = {}
        self.cancel_supported = False
        self.write_lock = asyncio.Lock()
        self.closed = False

    async def send_json(self, body):
        async with self.write_lock:
            await self.send_text(json.dumps(body, separators=(",", ":")))

    async def request(self, method, path, params=None, body=None, timeout=30):
        if self.closed:
            raise APIError(503, "NODE_UNAVAILABLE", "节点通道已断开")
        if len(self.pending) >= 16:
            raise APIError(503, "NODE_BUSY", "节点通道并发已满，请稍后重试")
        request_id = str(uuid4())
        future = asyncio.get_running_loop().create_future()
        self.pending[request_id] = future
        try:
            await self.send_json(
                {
                    "type": "request",
                    "id": request_id,
                    "method": method,
                    "path": path,
                    "params": params or [],
                    "body": body,
                }
            )
            return await asyncio.wait_for(future, timeout)
        except asyncio.CancelledError:
            future.cancel()
            raise
        except asyncio.TimeoutError as error:
            raise APIError(
                504, "NODE_TIMEOUT", "节点请求超时；采集重试请沿用原 request_id"
            ) from error
        finally:
            self.pending.pop(request_id, None)
            if future.cancelled() and self.cancel_supported and cancellable_query(method, path):
                with suppress(Exception):
                    await asyncio.wait_for(self.send_json({"type": "cancel", "id": request_id}), .25)

    async def incoming(self, message):
        if isinstance(message, bytes):
            request_id, response = decode_response(message)
            future = self.pending.get(request_id)
            if future and not future.done():
                future.set_result(response)
            return
        if len(message.encode()) > 1024 * 1024:
            raise ValueError("Oversized request")
        item = json.loads(message)
        if item.get("type") == "ping":
            await self.send_json({"type": "pong"})
            return
        if item.get("type") == "pong":
            return
        if item.get("type") == "cancel":
            UUID(item["id"])
            if task := self.analysis_tasks.get(item["id"]):
                task.cancel()
            return
        if item.get("type") != "request":
            raise ValueError("Unknown message type")
        UUID(item["id"])
        if len(self.tasks) >= 8:
            await self.reply(
                item["id"],
                httpx.Response(
                    503,
                    json={"error": {"code": "NODE_BUSY", "message": "节点并发已满"}},
                ),
            )
            return
        cancellable = cancellable_query(item.get("method"), item.get("path", ""))
        if item["id"] in self.analysis_tasks:
            raise ValueError("Duplicate analysis request ID")
        task = asyncio.create_task(self.dispatch(item))
        self.tasks.add(task)
        if cancellable:
            self.analysis_tasks[item["id"]] = task

        def release(completed):
            self.tasks.discard(completed)
            if cancellable:
                self.analysis_tasks.pop(item["id"], None)

        task.add_done_callback(release)

    async def dispatch(self, item):
        try:
            response = await self.handler(item)
        except APIError as error:
            response = httpx.Response(
                error.status,
                json={"error": {"code": error.code, "message": error.message}},
            )
        except Exception:
            response = httpx.Response(
                502,
                json={"error": {"code": "RPC_FAILED", "message": "节点请求执行失败"}},
            )
        if not self.closed:
            try:
                await self.reply(item["id"], response)
            except Exception:
                pass

    async def reply(self, request_id, response):
        payload = encode_response(request_id, response)
        async with self.write_lock:
            await self.send_bytes(payload)

    async def close(self):
        self.closed = True
        for future in self.pending.values():
            if not future.done():
                future.set_exception(
                    APIError(
                        503, "NODE_UNAVAILABLE", "节点通道断开；历史数据仍保留在节点"
                    )
                )
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self.analysis_tasks.clear()


class LinkHub:
    def __init__(self, app):
        self.app = app
        self.connections = {}

    async def request(self, node, method, path, params=None, body=None, timeout=30):
        if not allowed(method, path):
            raise APIError(403, "RPC_PATH_DENIED", "不允许通过节点通道请求该接口")
        connection = self.connections.get(node["id"])
        if not connection:
            raise APIError(503, "NODE_UNAVAILABLE", "Agent 主动通道未连接")
        return await connection[1].request(method, path, params, body, timeout)

    async def disconnect(self, node_id):
        existing = self.connections.get(str(node_id))
        if existing:
            await existing[0].close(code=1000)

    async def close(self):
        await asyncio.gather(
            *(ws.close(code=1001) for ws, _ in list(self.connections.values())),
            return_exceptions=True,
        )


def create_link_router(app):
    router = APIRouter(prefix="/api/v1/link", tags=["机器通道"])
    db = app.state.database

    @router.websocket("/agents/{node_id}")
    async def channel(ws: WebSocket, node_id: UUID):
        if ws.headers.get("origin"):
            await ws.close(code=1008)
            return
        with db.connect() as c:
            node = c.execute(
                "SELECT * FROM nodes WHERE id=?", (str(node_id),)
            ).fetchone()
        supplied = ws.headers.get("authorization", "").encode("utf-8")
        accepted = (
            node is not None
            and node["transport"] == "wss"
            and hmac.compare_digest(supplied, ("Bearer " + node["token"]).encode())
        )
        if node and node["transport"] == "wss" and not accepted:
            with db.connect() as c:
                pending = c.execute(
                    "SELECT id,token FROM credential_rotations WHERE node_id=? AND state='pending'",
                    (str(node_id),),
                ).fetchall()
                for candidate in pending:
                    if hmac.compare_digest(
                        supplied, ("Bearer " + candidate["token"]).encode()
                    ):
                        c.execute(
                            "UPDATE nodes SET token=? WHERE id=?",
                            (candidate["token"], str(node_id)),
                        )
                        c.execute(
                            "UPDATE credential_rotations SET state='completed' WHERE id=?",
                            (candidate["id"],),
                        )
                        accepted = True
                        break
        if not accepted:
            await ws.close(code=1008)
            return
        with db.connect() as c:
            # Claim a never-connected registration before accepting the
            # socket so admin cleanup cannot race the first connection.
            claimed = c.execute("""UPDATE nodes SET installation_status=CASE WHEN installation_status='enrolled'
                THEN 'connected' ELSE installation_status END
                WHERE id=? AND transport='wss' AND token=?""", (str(node_id), supplied[7:].decode())).rowcount
        if not claimed:
            await ws.close(code=1008)
            return
        hub = app.state.links
        await ws.accept()
        await hub.disconnect(str(node_id))

        async def handler(item):
            if item.get("method") != "GET" or item.get("path") != "/link/status":
                raise APIError(403, "RPC_PATH_DENIED", "机器身份不能访问面板管理接口")
            peer.cancel_supported = (item.get("body") or {}).get("cancel_queries") is True
            with db.connect() as c:
                c.execute(
                    "UPDATE nodes SET checked_at=?,reachability='online',health_error=NULL,agent_version=?,agent_build=?,installation_status='online' WHERE id=?",
                    (
                        time.time(),
                        str((item.get("body") or {}).get("version", ""))[:32],
                        str((item.get("body") or {}).get("build", ""))[:96],
                        str(node_id),
                    ),
                )
            return httpx.Response(200, json={"connected": True, "version": VERSION})

        peer = RPCPeer(ws.send_text, ws.send_bytes, handler)
        hub.connections[str(node_id)] = (ws, peer)
        with db.connect() as c:
            c.execute(
                "UPDATE nodes SET reachability='online',checked_at=?,health_error=NULL WHERE id=?",
                (time.time(), str(node_id)),
            )
        try:
            while True:
                message = await asyncio.wait_for(ws.receive(), 45)
                if message["type"] == "websocket.disconnect":
                    break
                with db.connect() as c:
                    current = c.execute(
                        "SELECT token FROM nodes WHERE id=?", (str(node_id),)
                    ).fetchone()
                if not current or not hmac.compare_digest(
                    supplied, ("Bearer " + current[0]).encode()
                ):
                    await ws.close(code=1008)
                    break
                await peer.incoming(
                    message.get("bytes")
                    if message.get("bytes") is not None
                    else message.get("text", "")
                )
        except (WebSocketDisconnect, asyncio.TimeoutError, ValueError, KeyError):
            pass
        finally:
            await peer.close()
            with suppress(RuntimeError, WebSocketDisconnect):
                await ws.close(code=1000)
            if hub.connections.get(str(node_id), (None,))[0] is ws:
                hub.connections.pop(str(node_id), None)
                with db.connect() as c:
                    c.execute(
                        "UPDATE nodes SET reachability='offline',checked_at=?,health_error='主动通道已断开' WHERE id=?",
                        (time.time(), str(node_id)),
                    )

    return router
