import asyncio
import ipaddress
import json
import time
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from fastapi import APIRouter, Request, Response, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, HttpUrl

from ..http_utils import APIError, utc
from ..auth.client import challenge_message, tls_context, user_agent
from ..monitor.capture_api import StartCapture
from ..ingest.alerts import RuleBody
from ..monitor.monitor import StartMonitor
from ..storage.storage import StoragePolicyUpdate
from ..analysis.book import annotate_page, trust_filter
from ..analysis.ip import IPQuery
from ..detection.api import DetectionRule, EvaluationRange
from ..exports import PacketSelection
from ..storage.removal import BatchRemoval, CaptureSelection
from .link import allowed, cancellable_query
from ..analysis.query import relay_analysis


class NodeBody(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    base_url: HttpUrl
    token: str = Field(min_length=24, max_length=512, pattern=r"^[!-~]+$")


class NodeUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    base_url: HttpUrl | None = None
    token: str | None = Field(
        default=None, min_length=24, max_length=512, pattern=r"^[!-~]+$"
    )


def node_summary(row):
    return {
        "node_id": row["id"],
        "name": row["name"],
        "base_url": row["base_url"],
        "token_configured": True,
        "transport": row["transport"],
        "agent_version": row["agent_version"],
        "installation_status": row["installation_status"],
        "agent_build": row["agent_build"],
        "created_at": utc(row["created_at"]),
        "checked_at": utc(row["checked_at"]),
        "reachability": row["reachability"],
        "error": row["health_error"],
        "health": json.loads(row["health_json"]) if row["health_json"] else None,
    }


def node_url(value, settings):
    text = str(value).rstrip("/")
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise APIError(422, "INVALID_NODE_URL", "节点地址须使用 HTTP 或 HTTPS 协议并包含主机")
    if parts.username or parts.password or parts.query or parts.fragment or parts.path:
        raise APIError(
            422,
            "INVALID_NODE_URL",
            "节点地址仅包含协议、主机和端口，不可包含路径、查询参数或凭据",
        )
    try:
        loopback = ipaddress.ip_address(parts.hostname).is_loopback
    except ValueError:
        loopback = parts.hostname == "localhost"
    if (
        parts.scheme != "https"
        and not loopback
        and not settings.allow_insecure_node_http
    ):
        raise APIError(
            422, "HTTPS_REQUIRED", "远程节点须使用 HTTPS；本机回环地址可用 HTTP"
        )
    return text


class NodeGateway:
    def __init__(self, settings, database, links=None):
        self.settings, self.database, self.links = settings, database, links
        self.client = httpx.AsyncClient(
            verify=tls_context(settings.node_ca_bundle),
            headers={"User-Agent": user_agent("Panel")},
            trust_env=False,
            follow_redirects=False,
            limits=httpx.Limits(max_connections=16, max_keepalive_connections=8),
        )
        self.probes = asyncio.Semaphore(8)

    async def close(self):
        await self.client.aclose()

    def get(self, node_id):
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT * FROM nodes WHERE id=?", (str(node_id),)
            ).fetchone()
        if not row:
            raise APIError(404, "NODE_NOT_FOUND", "未找到登记节点")
        return row

    def record(self, node_id, state, error=None, health=None):
        with self.database.connect() as connection:
            connection.execute(
                "UPDATE nodes SET checked_at=?, reachability=?, health_error=?, health_json=? WHERE id=?",
                (
                    time.time(),
                    state,
                    error,
                    json.dumps(health, ensure_ascii=False) if health else None,
                    node_id,
                ),
            )

    async def request(self, node, method, path, params=None, body=None, quick=False):
        if not allowed(method, path):
            raise APIError(404, "NODE_PATH_DENIED", "节点接口未在转发白名单中")
        query = method == "GET" or path.endswith(("/ips/query", "/events/evaluate", "/export", "/batch"))
        budget = (
            self.settings.node_timeout_seconds
            if quick or not query
            else self.settings.node_query_timeout_seconds
        )
        if node["transport"] == "wss":
            if not self.links:
                raise APIError(503, "NODE_UNAVAILABLE", "主动通道尚未就绪")
            return await self.links.request(node, method, path, params, body, budget)
        address = node_url(node["base_url"], self.settings)

        async def perform():
            async with self.client.stream(
                method,
                address + "/api/v1" + path,
                params=params,
                json=body,
                headers={"Authorization": "Bearer " + node["token"]},
                timeout=budget,
                follow_redirects=False,
            ) as response:
                if challenge_message(response.headers):
                    raise APIError(502, "NODE_CLOUDFLARE_CHALLENGE", "节点连接收到 Cloudflare 质询，请使用允许 Panel 通信的 HTTPS 节点地址")
                if response.status_code in (401, 403):
                    raise APIError(
                        502, "NODE_AUTH_FAILED", "节点令牌校验失败，请更新该节点凭据"
                    )
                if 300 <= response.status_code < 400:
                    raise APIError(
                        502,
                        "NODE_REDIRECT_REFUSED",
                        "节点返回了重定向，请直接登记最终 HTTPS 地址",
                    )
                content, size = [], 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > 32 * 1024**2:
                        raise APIError(
                            502, "NODE_RESPONSE_TOO_LARGE", "节点响应超过 32 MiB 限制"
                        )
                    content.append(chunk)
                headers = {
                    key: value
                    for key, value in response.headers.items()
                    if key.lower()
                    not in ("content-encoding", "content-length", "transfer-encoding")
                }
                return httpx.Response(
                    response.status_code, content=b"".join(content), headers=headers
                )

        try:
            return await asyncio.wait_for(perform(), timeout=budget)
        except (asyncio.TimeoutError, httpx.TimeoutException) as error:
            self.record(node["id"], "timeout", "节点请求超时")
            raise APIError(
                504,
                "NODE_TIMEOUT",
                "节点请求超时；创建任务时可使用原 request_id 重试，避免重复采集",
            ) from error
        except httpx.TransportError as error:
            self.record(node["id"], "offline", "无法连接节点")
            raise APIError(
                503, "NODE_UNAVAILABLE", "无法连接该节点，请检查地址、证书与管理网络"
            ) from error

    async def probe(self, node):
        async with self.probes:
            try:
                response = await self.request(node, "GET", "/health", quick=True)
                health = response.json()
                if response.status_code != 200 or health.get("mode") != "agent":
                    raise APIError(
                        502, "INVALID_AGENT", "该地址未提供兼容的 Agent 服务"
                    )
                self.record(node["id"], "online", health=health)
                return health
            except (ValueError, AttributeError) as error:
                self.record(node["id"], "invalid", "节点健康响应无效")
                raise APIError(502, "INVALID_AGENT", "节点健康响应无效") from error
            except APIError as error:
                state = {
                    "NODE_TIMEOUT": "timeout",
                    "NODE_UNAVAILABLE": "offline",
                    "NODE_AUTH_FAILED": "unauthorized",
                }.get(error.code, "invalid")
                self.record(node["id"], state, error.message)
                raise


def create_node_router(app):
    router = APIRouter(prefix="/api/v1/nodes", tags=["远程节点"])
    database, settings = app.state.database, app.state.settings

    @router.post("", status_code=201)
    def add_node(body: NodeBody):
        address = node_url(body.base_url, settings)
        with database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] >= 50:
                raise APIError(409, "NODE_LIMIT_EXCEEDED", "面板最多登记 50 个节点")
            if connection.execute(
                "SELECT 1 FROM nodes WHERE base_url=?", (address,)
            ).fetchone():
                raise APIError(409, "NODE_EXISTS", "该节点地址已登记")
            node_id = str(uuid4())
            connection.execute(
                "INSERT INTO nodes (id,name,base_url,token,created_at) VALUES (?,?,?,?,?)",
                (node_id, body.name, address, body.token, time.time()),
            )
            row = connection.execute(
                "SELECT * FROM nodes WHERE id=?", (node_id,)
            ).fetchone()
        return node_summary(row)

    @router.get("")
    async def list_nodes(refresh: bool = Query(True)):
        with database.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM nodes ORDER BY created_at,id"
            ).fetchall()
        if refresh:
            await asyncio.gather(
                *(app.state.gateway.probe(row) for row in rows), return_exceptions=True
            )
        with database.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM nodes ORDER BY created_at,id"
            ).fetchall()
        return {"items": [node_summary(row) for row in rows], "total": len(rows)}

    @router.put("/{node_id}")
    def update_node(node_id: UUID, body: NodeUpdate):
        node = app.state.gateway.get(node_id)
        if node["transport"] == "wss" and (
            body.base_url is not None or body.token is not None
        ):
            raise APIError(
                422, "WSS_IDENTITY_MANAGED", "主动节点使用独立通道身份，请使用凭据轮换"
            )
        if node["transport"] == "http" and body.base_url is None:
            raise APIError(422, "NODE_URL_REQUIRED", "HTTP 节点需要管理地址")
        address = (
            node["base_url"]
            if node["transport"] == "wss"
            else node_url(body.base_url, settings)
        )
        with database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if not connection.execute(
                "SELECT 1 FROM nodes WHERE id=?", (str(node_id),)
            ).fetchone():
                raise APIError(404, "NODE_NOT_FOUND", "未找到登记节点")
            if connection.execute(
                "SELECT 1 FROM nodes WHERE base_url=? AND id!=?",
                (address, str(node_id)),
            ).fetchone():
                raise APIError(409, "NODE_EXISTS", "该节点地址已登记")
            connection.execute(
                "UPDATE nodes SET name=?,base_url=?,token=COALESCE(?,token),reachability='unknown',checked_at=NULL,health_json=NULL,health_error=NULL WHERE id=?",
                (body.name, address, body.token, str(node_id)),
            )
        return node_summary(app.state.gateway.get(node_id))

    @router.delete("/{node_id}")
    async def delete_node(node_id: UUID):
        with database.connect() as connection:
            if not connection.execute(
                "DELETE FROM nodes WHERE id=?", (str(node_id),)
            ).rowcount:
                raise APIError(404, "NODE_NOT_FOUND", "未找到登记节点")
        await app.state.links.disconnect(node_id)
        return {"deleted": True, "node_id": str(node_id)}

    @router.get("/{node_id}/health")
    async def health(node_id: UUID):
        return await app.state.gateway.probe(app.state.gateway.get(node_id))

    async def relay(node_id, request, suffix, method="GET", supplied_body=None, fields=()):
        node = app.state.gateway.get(node_id)
        cancellable = cancellable_query(method, suffix)
        timed = cancellable or (method == "GET" and suffix in ("/captures", "/history", "/monitor/jobs"))
        probe_ms = None
        if (
            not node["health_json"]
            or json.loads(node["health_json"]).get("mode") != "agent"
        ):
            started = time.perf_counter()
            await app.state.gateway.probe(node)
            probe_ms = (time.perf_counter() - started) * 1000
        try:
            body = supplied_body if supplied_body is not None else (
                await request.json()
                if method in ("POST", "PUT") and await request.body()
                else None
            )
        except ValueError as error:
            raise APIError(
                422, "INVALID_PARAMETER", "请求体必须是有效的 JSON"
            ) from error
        started = time.perf_counter()
        operation = app.state.gateway.request(
            node, method, suffix, params=request.query_params.multi_items(), body=body
        )
        response = await relay_analysis(request, operation) if cancellable else await operation
        rpc_ms = (time.perf_counter() - started) * 1000
        metrics = []
        if timed:
            if agent_timings := response.headers.get("server-timing"):
                metrics.append(agent_timings)
            metrics.append(f"agent_rpc;dur={rpc_ms:.3f}")
            if probe_ms is not None:
                metrics.append(f"agent_probe;dur={probe_ms:.3f}")
        if fields and response.is_success:
            try:
                started = time.perf_counter()
                page = response.json()
                if isinstance(page, dict) and isinstance(page.get("items"), list):
                    def annotate_results():
                        page.pop("geoip_status", None)
                        for item in page["items"]:
                            item.pop("address_geo", None)
                        with database.read() as connection:
                            annotate_page(connection, page, fields, node_id, app.state.geoip)

                    await asyncio.to_thread(annotate_results)
                    annotated = time.perf_counter()
                    result = JSONResponse(page)
                    if timed:
                        metrics.extend((f"panel_annotate;dur={(annotated - started) * 1000:.3f}",
                                        f"panel_serialize;dur={(time.perf_counter() - annotated) * 1000:.3f}"))
                        result.headers["Server-Timing"] = ", ".join(metrics)
                    return result
            except (ValueError, TypeError, AttributeError):
                raise APIError(502, "INVALID_AGENT_RESPONSE", "节点返回的查询结果格式有误") from None
        headers = {
            key: value
            for key, value in response.headers.items()
            if key.lower()
            in (
                "content-type",
                "content-disposition",
                "cache-control",
                "x-packet-id",
                "x-frame-length",
                "x-captured-length",
                "x-packet-source",
            )
        }
        if metrics:
            headers["Server-Timing"] = ", ".join(metrics)
        return Response(
            content=response.content, status_code=response.status_code, headers=headers
        )

    async def ip_query(node_id, request, suffix, body):
        with database.read() as connection:
            addresses = trust_filter(connection, node_id, body.trust)
        payload = body.model_dump(mode="json")
        payload.update(trust=None, address_filter=addresses)
        return await relay(node_id, request, suffix, "POST", payload, ("ip",))

    @router.post("/{node_id}/captures/{capture_id}/ips/query")
    async def capture_ips(node_id: UUID, capture_id: UUID, body: IPQuery, request: Request):
        return await ip_query(node_id, request, f"/captures/{capture_id}/ips/query", body)

    @router.post("/{node_id}/analysis/monitors/{job_id}/ips/query")
    async def monitor_ips(node_id: UUID, job_id: UUID, body: IPQuery, request: Request):
        return await ip_query(node_id, request, f"/analysis/monitors/{job_id}/ips/query", body)

    @router.post("/{node_id}/captures/{capture_id}/events/evaluate")
    async def capture_evaluate_events(node_id: UUID, capture_id: UUID, request: Request, body: EvaluationRange):
        return await relay(node_id, request, f"/captures/{capture_id}/events/evaluate", "POST")

    @router.post("/{node_id}/analysis/monitors/{job_id}/events/evaluate")
    async def monitor_evaluate_events(node_id: UUID, job_id: UUID, request: Request, body: EvaluationRange):
        return await relay(node_id, request, f"/analysis/monitors/{job_id}/events/evaluate", "POST")

    @router.get("/{node_id}/detection/presets")
    async def detection_presets(node_id: UUID, request: Request):
        return await relay(node_id, request, "/detection/presets")

    @router.post("/{node_id}/detection/presets/{profile}")
    async def install_detection_preset(node_id: UUID, profile: str, request: Request):
        if profile not in ("public", "web", "enterprise"):
            raise APIError(404, "PRESET_NOT_FOUND", "未找到检测场景预设")
        return await relay(node_id, request, f"/detection/presets/{profile}", "POST")

    @router.get("/{node_id}/detection/rules")
    async def detection_rules(node_id: UUID, request: Request):
        return await relay(node_id, request, "/detection/rules")

    @router.post("/{node_id}/detection/rules", status_code=201)
    async def add_detection_rule(node_id: UUID, request: Request, body: DetectionRule):
        return await relay(node_id, request, "/detection/rules", "POST")

    @router.put("/{node_id}/detection/rules/{rule_id}")
    async def edit_detection_rule(node_id: UUID, rule_id: UUID, request: Request, body: DetectionRule):
        return await relay(node_id, request, f"/detection/rules/{rule_id}", "PUT")

    @router.delete("/{node_id}/detection/rules/{rule_id}")
    async def delete_detection_rule(node_id: UUID, rule_id: UUID, request: Request):
        return await relay(node_id, request, f"/detection/rules/{rule_id}", "DELETE")

    @router.get("/{node_id}/capture/interfaces")
    async def interfaces(node_id: UUID, request: Request):
        return await relay(node_id, request, "/capture/interfaces")

    @router.get("/{node_id}/history")
    async def history(node_id: UUID, request: Request):
        return await relay(node_id, request, "/history")

    @router.get("/{node_id}/analysis/monitors/{job_id}")
    async def analysis_summary(node_id: UUID, job_id: UUID, request: Request):
        return await relay(node_id, request, f"/analysis/monitors/{job_id}")

    @router.get("/{node_id}/analysis/monitors/{job_id}/{resource}")
    async def analysis_resource(
        node_id: UUID, job_id: UUID, resource: str, request: Request
    ):
        if resource not in (
            "packets",
            "flows",
            "traffic",
            "insights",
            "alerts",
            "coverage",
            "events",
        ):
            raise APIError(404, "NOT_FOUND", "未知分析资源")
        fields = {"packets": ("source_ip", "destination_ip"), "flows": ("a_ip", "b_ip")}.get(resource, ())
        return await relay(node_id, request, f"/analysis/monitors/{job_id}/{resource}", fields=fields)

    @router.put("/{node_id}/monitor/jobs/{job_id}/recovery")
    async def recovery(node_id: UUID, job_id: UUID, request: Request):
        return await relay(node_id, request, f"/monitor/jobs/{job_id}/recovery", "PUT")

    @router.get("/{node_id}/storage")
    async def storage(node_id: UUID, request: Request):
        return await relay(node_id, request, "/storage")

    @router.put("/{node_id}/storage")
    async def storage_update(
        node_id: UUID, request: Request, body: StoragePolicyUpdate
    ):
        return await relay(node_id, request, "/storage", "PUT")

    @router.post("/{node_id}/storage/maintenance")
    async def storage_maintenance(node_id: UUID, request: Request):
        return await relay(node_id, request, "/storage/maintenance", "POST")

    @router.post("/{node_id}/storage/metadata/preview")
    async def storage_metadata_preview(node_id: UUID, request: Request):
        return await relay(node_id, request, "/storage/metadata/preview", "POST")

    @router.post("/{node_id}/storage/maintenance/{task_id}/cancel")
    async def storage_metadata_cancel(node_id: UUID, task_id: UUID, request: Request):
        return await relay(node_id, request, f"/storage/maintenance/{task_id}/cancel", "POST")

    @router.get("/{node_id}/storage/maintenance/{task_id}")
    async def storage_maintenance_status(node_id: UUID, task_id: UUID, request: Request):
        return await relay(node_id, request, f"/storage/maintenance/{task_id}")

    @router.get("/{node_id}/monitor/interface-traffic")
    async def monitor_counters(node_id: UUID, request: Request):
        return await relay(node_id, request, "/monitor/interface-traffic")

    @router.get("/{node_id}/monitor/jobs")
    async def monitors(node_id: UUID, request: Request):
        return await relay(node_id, request, "/monitor/jobs")

    @router.post("/{node_id}/monitor/jobs")
    async def monitor_start(node_id: UUID, request: Request, body: StartMonitor):
        return await relay(node_id, request, "/monitor/jobs", "POST")

    @router.get("/{node_id}/monitor/jobs/{job_id}")
    async def monitor_job(node_id: UUID, job_id: UUID, request: Request):
        return await relay(node_id, request, f"/monitor/jobs/{job_id}")

    @router.get("/{node_id}/monitor/jobs/{job_id}/{resource}")
    async def monitor_resource(
        node_id: UUID, job_id: UUID, resource: str, request: Request
    ):
        if resource not in ("traffic", "segments", "summary-samples"):
            raise APIError(404, "NOT_FOUND", "未知监控资源")
        return await relay(node_id, request, f"/monitor/jobs/{job_id}/{resource}")

    @router.post("/{node_id}/monitor/jobs/{job_id}/{action}")
    async def monitor_action(
        node_id: UUID, job_id: UUID, action: str, request: Request
    ):
        if action not in ("pause", "resume", "stop"):
            raise APIError(404, "NOT_FOUND", "未知监控操作")
        return await relay(node_id, request, f"/monitor/jobs/{job_id}/{action}", "POST")

    @router.get("/{node_id}/capture/jobs")
    async def jobs(node_id: UUID, request: Request):
        return await relay(node_id, request, "/capture/jobs")

    @router.post("/{node_id}/capture/jobs", status_code=202)
    async def start_job(node_id: UUID, request: Request, body: StartCapture):
        return await relay(node_id, request, "/capture/jobs", "POST")

    @router.get("/{node_id}/capture/jobs/{job_id}")
    async def job(node_id: UUID, job_id: UUID, request: Request):
        return await relay(node_id, request, f"/capture/jobs/{job_id}")

    @router.post("/{node_id}/capture/jobs/{job_id}/stop")
    async def stop(node_id: UUID, job_id: UUID, request: Request):
        return await relay(node_id, request, f"/capture/jobs/{job_id}/stop", "POST")

    @router.get("/{node_id}/captures")
    async def captures(node_id: UUID, request: Request):
        return await relay(node_id, request, "/captures")

    @router.post("/{node_id}/captures/batch")
    async def remove_selected(node_id: UUID, request: Request, body: BatchRemoval):
        return await relay(node_id, request, "/captures/batch", "POST", body.model_dump(mode="json"))

    @router.post("/{node_id}/captures/export")
    async def export_selected(node_id: UUID, request: Request, body: CaptureSelection):
        return await relay(node_id, request, "/captures/export", "POST", body.model_dump(mode="json"))

    @router.post("/{node_id}/captures/{capture_id}/packets/export")
    async def export_capture_packets(node_id: UUID, capture_id: UUID, request: Request, body: PacketSelection):
        return await relay(node_id, request, f"/captures/{capture_id}/packets/export", "POST", body.model_dump(mode="json"))

    @router.post("/{node_id}/analysis/monitors/{job_id}/packets/export")
    async def export_monitor_packets(node_id: UUID, job_id: UUID, request: Request, body: PacketSelection):
        return await relay(node_id, request, f"/analysis/monitors/{job_id}/packets/export", "POST", body.model_dump(mode="json"))

    @router.get("/{node_id}/captures/{capture_id}")
    async def capture(node_id: UUID, capture_id: UUID, request: Request):
        return await relay(node_id, request, f"/captures/{capture_id}")

    @router.delete("/{node_id}/captures/{capture_id}")
    async def delete_capture(node_id: UUID, capture_id: UUID, request: Request):
        return await relay(node_id, request, f"/captures/{capture_id}", "DELETE")

    @router.delete("/{node_id}/captures/{capture_id}/raw")
    async def clear_raw(node_id: UUID, capture_id: UUID, request: Request):
        return await relay(node_id, request, f"/captures/{capture_id}/raw", "DELETE")

    @router.get("/{node_id}/captures/{capture_id}/{resource}")
    async def resource(
        node_id: UUID, capture_id: UUID, resource: str, request: Request
    ):
        if resource not in ("flows", "traffic", "packets", "alerts", "insights", "events"):
            raise APIError(404, "NOT_FOUND", "未找到节点查询接口")
        fields = {"packets": ("source_ip", "destination_ip"), "flows": ("a_ip", "b_ip")}.get(resource, ())
        return await relay(node_id, request, f"/captures/{capture_id}/{resource}", fields=fields)

    @router.get("/{node_id}/captures/{capture_id}/packets/{packet_id}")
    async def packet(node_id: UUID, capture_id: UUID, packet_id: int, request: Request):
        return await relay(
            node_id, request, f"/captures/{capture_id}/packets/{packet_id}"
        )

    @router.get("/{node_id}/captures/{capture_id}/packets/{packet_id}/bytes")
    async def packet_bytes(
        node_id: UUID, capture_id: UUID, packet_id: int, request: Request
    ):
        return await relay(
            node_id, request, f"/captures/{capture_id}/packets/{packet_id}/bytes"
        )

    @router.post("/{node_id}/captures/{capture_id}/alerts/evaluate")
    async def evaluate(node_id: UUID, capture_id: UUID, request: Request):
        return await relay(
            node_id, request, f"/captures/{capture_id}/alerts/evaluate", "POST"
        )

    @router.get("/{node_id}/alert-rules")
    async def rules(node_id: UUID, request: Request):
        return await relay(node_id, request, "/alert-rules")

    @router.post("/{node_id}/alert-rules", status_code=201)
    async def create_rule(node_id: UUID, request: Request, body: RuleBody):
        return await relay(node_id, request, "/alert-rules", "POST")

    @router.delete("/{node_id}/alert-rules/{rule_id}")
    async def delete_rule(node_id: UUID, rule_id: UUID, request: Request):
        return await relay(node_id, request, f"/alert-rules/{rule_id}", "DELETE")

    @router.put("/{node_id}/alert-rules/{rule_id}")
    async def update_rule(
        node_id: UUID, rule_id: UUID, request: Request, body: RuleBody
    ):
        return await relay(node_id, request, f"/alert-rules/{rule_id}", "PUT")

    return router
