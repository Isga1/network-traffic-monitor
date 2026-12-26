import time
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field

from ..http_utils import APIError, utc
from ..packets.api import packet_boundary


class RuleBody(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, allow_inf_nan=False, extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    metric: Literal["packets_per_second", "bytes_per_second"]
    direction: Literal["all", "inbound", "outbound", "unknown"] = "all"
    comparison: Literal["gt", "gte"] = "gt"
    threshold: float = Field(gt=0, le=9_000_000_000_000_000)
    severity: Literal["warning", "critical"] = "warning"
    enabled: bool = True


def rule_summary(row):
    return {**{key: row[key] for key in ("name", "metric", "direction", "comparison", "threshold", "severity", "revision")},
            "rule_id": row["id"], "enabled": bool(row["enabled"]), "created_at": utc(row["created_at"]), "updated_at": utc(row["updated_at"])}


def evaluate_capture(connection, capture_id: str) -> dict:
    """Evaluate successful, one-second aggregate buckets without needing raw packets."""
    before = connection.execute("SELECT COUNT(*) FROM alerts WHERE capture_id=?", (capture_id,)).fetchone()[0]
    rules = connection.execute("SELECT * FROM alert_rules WHERE enabled=1 ORDER BY created_at,id").fetchall()
    for rule in rules:
        column = "packet_count" if rule["metric"] == "packets_per_second" else "byte_count"
        comparison = ">" if rule["comparison"] == "gt" else ">="
        sql = f"SELECT bucket_start, SUM({column}) AS observed FROM traffic_buckets WHERE capture_id=?"
        parameters = [capture_id]
        if rule["direction"] != "all":
            sql += " AND direction=?"
            parameters.append(rule["direction"])
        sql += f" GROUP BY bucket_start HAVING SUM({column}) {comparison} ?"
        parameters.append(rule["threshold"])
        matches = connection.execute(sql, parameters)
        connection.executemany(
            "INSERT OR IGNORE INTO alerts (id,capture_id,rule_id,rule_name,rule_revision,metric,direction,comparison,threshold,observed_value,"
            "severity,window_start,window_end,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ((str(uuid4()), capture_id, rule["id"], rule["name"], rule["revision"], rule["metric"], rule["direction"], rule["comparison"],
              rule["threshold"], match["observed"], rule["severity"], match["bucket_start"], match["bucket_start"] + 1, time.time()) for match in matches))
    total = connection.execute("SELECT COUNT(*) FROM alerts WHERE capture_id=?", (capture_id,)).fetchone()[0]
    connection.execute("UPDATE captures SET alert_count=? WHERE id=?", (total, capture_id))
    return {"new_alerts": total - before, "total_alerts": total, "capture_id": capture_id}


def create_alert_router(database, completed_capture):
    router = APIRouter(prefix="/api/v1", tags=["阈值告警"])

    @router.get("/alert-rules")
    def rules():
        with database.connect() as connection:
            rows = connection.execute("SELECT * FROM alert_rules ORDER BY created_at DESC,id").fetchall()
        return {"items": [rule_summary(row) for row in rows], "total": len(rows)}

    @router.post("/alert-rules", status_code=201)
    def add_rule(body: RuleBody):
        with database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT COUNT(*) FROM alert_rules").fetchone()[0] >= 100:
                raise APIError(409, "RULE_LIMIT_EXCEEDED", "每个实例最多保留 100 条规则")
            rule_id, now = str(uuid4()), time.time()
            connection.execute("INSERT INTO alert_rules VALUES (?,?,?,?,?,?,?,?,1,?,?)",
                               (rule_id, body.name, body.metric, body.direction, body.comparison, body.threshold, body.severity, int(body.enabled), now, now))
            row = connection.execute("SELECT * FROM alert_rules WHERE id=?", (rule_id,)).fetchone()
        return rule_summary(row)

    @router.put("/alert-rules/{rule_id}")
    def edit_rule(rule_id: str, body: RuleBody):
        with database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute("UPDATE alert_rules SET name=?,metric=?,direction=?,comparison=?,threshold=?,severity=?,enabled=?,"
                                        "revision=revision+1,updated_at=? WHERE id=?",
                                        (body.name, body.metric, body.direction, body.comparison, body.threshold, body.severity, int(body.enabled), time.time(), rule_id))
            if not cursor.rowcount:
                raise APIError(404, "RULE_NOT_FOUND", "未找到告警规则")
            row = connection.execute("SELECT * FROM alert_rules WHERE id=?", (rule_id,)).fetchone()
        return rule_summary(row)

    @router.delete("/alert-rules/{rule_id}")
    def delete_rule(rule_id: str):
        with database.connect() as connection:
            if not connection.execute("DELETE FROM alert_rules WHERE id=?", (rule_id,)).rowcount:
                raise APIError(404, "RULE_NOT_FOUND", "未找到告警规则")
        return {"deleted": True, "rule_id": rule_id}

    @router.get("/captures/{capture_id}/alerts")
    def alerts(capture_id: str, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
               start: str | None = Query(None, max_length=40), end: str | None = Query(None, max_length=40)):
        capture = completed_capture(capture_id)
        first, last = packet_boundary(start), packet_boundary(end)
        if first is not None and last is not None and first >= last:
            raise APIError(422, "INVALID_TIME_RANGE", "开始时间必须早于结束时间")
        where, args = "capture_id=?", [capture_id]
        if first:
            where += " AND window_end>?"
            args.append(first[0])
        if last:
            where += " AND window_start<?"
            args.append(last[0] + bool(last[1]))
        with database.read() as connection:
            total = connection.execute("SELECT COUNT(*) FROM alerts WHERE " + where, args).fetchone()[0]
            rows = connection.execute(
                "SELECT * FROM alerts WHERE " + where + " ORDER BY window_start DESC,created_at DESC,id LIMIT ? OFFSET ?",
                [*args, limit, offset],
            ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item["alert_id"] = item.pop("id")
            for key in ("window_start", "window_end", "created_at"):
                item[key] = utc(item[key])
            items.append(item)
        return {"items": items, "total": total, "limit": limit, "offset": offset, "window_applied": bool(first or last),
                "evaluation_status": capture["analysis_threshold_status"]}

    @router.post("/captures/{capture_id}/alerts/evaluate")
    def reevaluate(capture_id: str):
        capture=completed_capture(capture_id)
        if capture["analysis_traffic_grain"] != 1:
            raise APIError(410, "ALERT_RESOLUTION_UNAVAILABLE", "缺少秒级统计，当前批次的速率阈值不可评估")
        if hasattr(database,'storage') and time.time()-(capture['completed_at'] or capture['created_at'])>database.storage.policy().seconds_days*86400:
            raise APIError(410,'TRAFFIC_RESOLUTION_EXPIRED','秒级聚合已回收，无法重新评估秒级阈值')
        with database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if capture["import_mode"]:
                windows = connection.execute("SELECT COUNT(*) FROM traffic_buckets WHERE capture_id=?", (capture_id,)).fetchone()[0]
                rules = connection.execute("SELECT COUNT(*) FROM alert_rules WHERE enabled=1").fetchone()[0]
                if windows * rules > 8192:
                    raise APIError(422, "ALERT_EVALUATION_LIMIT", "该批次的待评估阈值窗口超过单次处理预算")
                connection.execute("UPDATE captures SET analysis_threshold_status='available' WHERE id=?", (capture_id,))
            result=evaluate_capture(connection, capture_id)
            if hasattr(database,'storage'):
                from ..storage.storage import protect_alerts
                protect_alerts(connection,capture_id,database.storage.policy().full_hours)
            return result

    return router
