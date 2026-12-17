"""Configurable detection rules and opt-in starting profiles."""
import ipaddress
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Metric = Literal["port_scan", "host_scan", "syn_burst", "tcp_failures",
                 "bytes_spike", "pps_spike", "ssh_suspicious", "http_path_scan"]
SEVERITIES = ("info", "warning", "critical")


class RuleScope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["all", "capture", "monitor"] = "all"
    direction: Literal["all", "inbound", "outbound", "unknown"] = "all"
    sources: list[str] = Field(default_factory=list, max_length=32)
    destinations: list[str] = Field(default_factory=list, max_length=32)
    ports: list[int] = Field(default_factory=list, max_length=32)

    @field_validator("sources", "destinations")
    @classmethod
    def networks(cls, values):
        return sorted({str(ipaddress.ip_network(value, strict=False)) for value in values})

    @field_validator("ports")
    @classmethod
    def port_numbers(cls, values):
        if any(port < 1 or port > 65535 for port in values):
            raise ValueError("端口必须介于 1 和 65535")
        return sorted(set(values))


class RulePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    minimum_samples: int = Field(5, ge=1, le=50_000)
    duration_seconds: int = Field(0, ge=0, le=1200)
    minimum_failure_ratio: float = Field(0, ge=0, le=1)
    baseline_multiplier: float = Field(3, ge=1.1, le=20)
    recovery_ratio: float = Field(.5, ge=.1, le=.95)
    recovery_seconds: int = Field(60, ge=5, le=1200)
    suppress_seconds: int = Field(120, ge=0, le=3600)
    escalate_after_seconds: int = Field(300, ge=0, le=3600)
    whitelist: list[str] = Field(default_factory=list, max_length=32)
    scope: RuleScope = Field(default_factory=RuleScope)

    @field_validator("whitelist")
    @classmethod
    def networks(cls, values):
        return sorted({str(ipaddress.ip_network(value, strict=False)) for value in values})


class DetectionRule(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=80)
    metric: Metric
    threshold: int = Field(ge=1, le=10**12)
    window_seconds: int = Field(30, ge=5, le=300)
    severity: Literal["info", "warning", "critical"] = "warning"
    enabled: bool = True
    policy: RulePolicy | None = None


PROFILES = {
    "public": ("公网服务器", 1, "inbound"),
    "web": ("Web 业务服务器", 2, "inbound"),
    "enterprise": ("企业内网", 1, "all"),
}

# Units are distinct targets, new connection attempts per window, bytes/s,
# or packets/s according to the metric.
TEMPLATES = (
    ("port_scan", "多端口探测", 20, 26, .6),
    ("host_scan", "水平主机探测", 16, 22, .6),
    ("syn_burst", "SYN Flood 迹象", 240, 240, .75),
    ("tcp_failures", "TCP 建连失败集中", 30, 45, .65),
    ("bytes_spike", "带宽突增", 2_000_000, 60, 0),
    ("pps_spike", "PPS 突增", 2000, 120, 0),
    ("ssh_suspicious", "SSH 端口可疑连接", 12, 16, .75),
    ("http_path_scan", "HTTP 路径探测", 18, 24, .65),
)


def preset_rules(profile):
    label, factor, direction = PROFILES[profile]
    return [
        DetectionRule(name=f"{label} · {name}", metric=metric, threshold=threshold * factor,
                      window_seconds=30,
                      severity="info" if metric in ("port_scan", "host_scan", "http_path_scan") else "warning",
                      enabled=metric != "http_path_scan" or profile == "web",
                      policy=RulePolicy(
                          minimum_samples=samples * factor, duration_seconds=60,
                          minimum_failure_ratio=failures, scope=RuleScope(
                              direction="all" if metric.endswith("_spike") else direction,
                              ports=[22] if metric == "ssh_suspicious" else []),
                      ))
        for metric, name, threshold, samples, failures in TEMPLATES
    ]
