"""Agent-owned dumpcap jobs; requests never accept commands, BPF or output paths."""
import ipaddress
import json
import logging
import os
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from ..config import Settings
from ..storage.db import Database
from ..http_utils import APIError, utc
from ..ingest.local_addresses import addresses_for_capture, canonical_ips
from ..ingest.service import ImportService

logger = logging.getLogger(__name__)


def dumpcap_health(settings: Settings) -> dict:
    if not settings.dumpcap_path:
        return {"available": False, "version": None, "message": "未找到 dumpcap，请安装 Wireshark 或设置 DUMPCAP_PATH"}
    try:
        result = subprocess.run([settings.dumpcap_path, "-v"], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=10)
        if result.returncode:
            raise OSError("dumpcap 无法启动")
        return {"available": True, "version": result.stdout.splitlines()[0], "message": None}
    except (OSError, subprocess.SubprocessError) as error:
        return {"available": False, "version": None, "message": f"dumpcap 不可用：{error}"}


def capture_interfaces(settings: Settings) -> list[dict]:
    if not settings.dumpcap_path:
        raise APIError(503, "DUMPCAP_UNAVAILABLE", "dumpcap 尚未安装")
    try:
        result = subprocess.run([settings.dumpcap_path, "-D", "-M"], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=10)
        if result.returncode:
            raise APIError(503, "INTERFACE_QUERY_FAILED", "无法查询网卡，请检查 Npcap/libpcap 与采集权限")
        interfaces = []
        try:
            entries = json.loads(result.stdout)
            for index, entry in enumerate(entries, 1):
                for name, info in entry.items():
                    if info.get("extcap"):
                        continue
                    addresses = []
                    for value in info.get("addrs", []):
                        try:
                            addresses.append(str(ipaddress.ip_address(value.split("%")[0])))
                        except ValueError:
                            pass
                    interfaces.append({"name": name, "index": index, "description": info.get("friendly_name") or name,
                                       "addresses": sorted(set(addresses)), "loopback": bool(info.get("loopback"))})
        except (ValueError, TypeError, AttributeError):
            # Older dumpcap builds may only have the textual listing.
            result = subprocess.run([settings.dumpcap_path, "-D"], capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", timeout=10, check=True)
            for line in result.stdout.splitlines():
                match = re.match(r"^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?$", line)
                if match and not match[2].startswith(("rpcap:", "TCP@", "sshdump")):
                    interfaces.append({"name": match[2], "index": int(match[1]), "description": match[3] or match[2],
                                       "addresses": [], "address_reason": "address_source_unavailable", "loopback": match[2] in ("lo", "lo0", r"\Device\NPF_Loopback")})
        if sys.platform.startswith("linux"):
            links = subprocess.run(["ip", "-j", "address", "show", "up"], capture_output=True,
                                   text=True, encoding="utf-8", timeout=10, check=True)
            entries = json.loads(links.stdout)
            if not isinstance(entries, list) or any(
                not isinstance(entry, dict) or not isinstance(entry.get("ifname"), str)
                or not isinstance(entry.get("addr_info", []), list)
                for entry in entries
            ):
                raise ValueError("Invalid ip address output")
            enabled = {entry["ifname"]: entry.get("addr_info", []) for entry in entries}
            interfaces = [item for item in interfaces if item["name"] in enabled]
            for item in interfaces:
                addresses = set()
                for address in enabled[item["name"]]:
                    if not isinstance(address, dict) or address.get("family") not in ("inet", "inet6"):
                        continue
                    if any(address.get(flag) or flag in (address.get("flags") or ())
                           for flag in ("tentative", "dadfailed")):
                        continue
                    try:
                        addresses.add(str(ipaddress.ip_address(address.get("local"))))
                    except ValueError:
                        continue
                item["addresses"] = sorted(addresses)
                item["address_reason"] = None if addresses else "no_interface_addresses"
        return [item for item in interfaces
                if not settings.capture_interfaces or item["name"] in settings.capture_interfaces]
    except (ValueError, subprocess.CalledProcessError) as error:
        raise APIError(503, "INTERFACE_QUERY_FAILED", "无法枚举已启用的网卡，请检查 iproute2 和 ip address 输出") from error
    except (OSError, subprocess.SubprocessError) as error:
        raise APIError(503, "INTERFACE_QUERY_FAILED", "网卡查询失败或超时，请检查采集工具及 Linux 的 iproute2") from error


def job_summary(row) -> dict:
    return {"job_id": row["id"], "request_id": row["request_id"], "status": row["status"],
            "interface": row["interface"], "profile": row["profile"], "duration_seconds": row["duration_seconds"],
            "max_bytes": row["max_bytes"], "local_ips": json.loads(row["local_ips"]), "source_label": row["source_label"],
            "local_ip_status": json.loads(row["local_ip_status"]) if row["local_ip_status"] else None,
            "created_at": utc(row["created_at"]), "started_at": utc(row["started_at"]), "finished_at": utc(row["finished_at"]),
            "capture_id": row["capture_id"] if row["status"] == "completed" else None,
            "result_deleted": bool(row["result_deleted"]),
            "stop_requested": bool(row["stop_requested"]), "end_reason": row["end_reason"],
            "error": {"code": row["error_code"], "message": row["error_message"]} if row["error_code"] else None}


class CaptureService:
    def __init__(self, settings: Settings, database: Database, imports: ImportService, analysis_ready: bool = True):
        self.settings, self.database, self.imports = settings, database, imports
        self.analysis_ready = analysis_ready
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="dumpcap-job")
        self.stops: dict[str, threading.Event] = {}
        self.lock = threading.Lock()
        self.closing = threading.Event()
        self.process_factory = subprocess.Popen

    def get(self, job_id: str):
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM capture_jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            raise APIError(404, "JOB_NOT_FOUND", "未找到采集任务")
        return row

    def create(self, body) -> dict:
        parameters = body.model_dump(mode="json")
        parameters["local_ips"] = canonical_ips(body.local_ips) if body.local_ips is not None else None
        parameters["source_label"] = body.source_label.strip()
        parameters["max_bytes"] = body.max_bytes if body.max_bytes is not None else self.settings.capture_max_bytes
        request_id = str(body.request_id)
        canonical = json.dumps({key: value for key, value in parameters.items() if key != "request_id"}, sort_keys=True)
        with self.database.capture_lock:
            with self.database.connect() as connection:
                existing = connection.execute("SELECT * FROM capture_jobs WHERE request_id=?", (request_id,)).fetchone()
                if existing:
                    if existing["parameters"] != canonical:
                        raise APIError(409, "REQUEST_ID_CONFLICT", "该 request_id 已用于不同参数，请使用新的请求标识")
                    return job_summary(existing)
                if connection.execute("SELECT 1 FROM capture_jobs WHERE status IN ('queued','capturing','analyzing')").fetchone():
                    raise APIError(409, "CAPTURE_BUSY", "该节点已有采集或解析任务")
                if connection.execute("SELECT 1 FROM monitor_jobs WHERE status IN ('queued','running','paused','stopping')").fetchone():
                    raise APIError(409,'CAPTURE_BUSY','该节点已有持续监控任务，请先停止持续监控')
            if not self.analysis_ready:
                raise APIError(503, "TSHARK_UNAVAILABLE", "TShark 不可用，无法分析采集结果")
            if body.duration_seconds > self.settings.capture_max_seconds or parameters["max_bytes"] > self.settings.capture_max_bytes:
                raise APIError(422, "CAPTURE_LIMIT_EXCEEDED", "采集时长或文件容量超过节点允许上限")
            if body.profile not in self.settings.capture_profiles:
                raise APIError(422, "INVALID_PROFILE", "请使用节点提供的采集预设")
            interfaces = {item["name"]: item for item in capture_interfaces(self.settings)}
            if body.interface not in interfaces:
                raise APIError(422, "INVALID_INTERFACE", "网卡不存在或不在节点允许列表中")
            local_ips, ip_status = addresses_for_capture(parameters["local_ips"], interfaces[body.interface])
            capacity = parameters["max_bytes"]
            storage = self.database.storage
            if not storage.has_capacity(capacity):
                storage.reclaim_capacity(capacity)
            job_id = str(uuid4())
            try:
                with self.database.storage_lock, self.database.connect() as connection:
                    if not storage.has_capacity(capacity):
                        raise APIError(507, "STORAGE_QUOTA_EXCEEDED", "节点原包配额不足，无法预留本次采集空间")
                    connection.execute("INSERT INTO capture_jobs (id,request_id,parameters,interface,profile,duration_seconds,max_bytes,local_ips,"
                                       "local_ip_status,source_label,created_at,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,'queued')",
                                       (job_id, request_id, canonical, body.interface, body.profile, body.duration_seconds,
                                        parameters["max_bytes"], json.dumps(local_ips), json.dumps(ip_status), body.source_label.strip(), time.time()))
            except sqlite3.IntegrityError as error:
                raise APIError(409, "CAPTURE_BUSY", "该节点已有采集任务") from error
            stop = threading.Event()
            with self.lock:
                self.stops[job_id] = stop
            initial = job_summary(self.get(job_id))
            self.executor.submit(self._run, job_id, stop)
            return initial

    def stop(self, job_id: str):
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM capture_jobs WHERE id=?", (job_id,)).fetchone()
            if not row:
                raise APIError(404, "JOB_NOT_FOUND", "未找到采集任务")
            if row["status"] == "queued":
                connection.execute("UPDATE capture_jobs SET status='cancelled', stop_requested=1, end_reason='cancelled', finished_at=? WHERE id=?", (time.time(), job_id))
            elif row["status"] == "capturing":
                connection.execute("UPDATE capture_jobs SET stop_requested=1 WHERE id=?", (job_id,))
            elif row["status"] == "analyzing":
                raise APIError(409, "CAPTURE_ANALYZING", "抓包已结束并正在解析，请等待完成")
        with self.lock:
            event = self.stops.get(job_id)
            if event:
                event.set()
        return job_summary(self.get(job_id))

    def close(self):
        self.closing.set()
        with self.lock:
            for event in self.stops.values():
                event.set()
        self.executor.shutdown(wait=True)

    @staticmethod
    def _stop_owned(process):
        if process.poll() is not None:
            return
        try:
            process.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
            process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    def _run(self, job_id: str, stop: threading.Event):
        capture_id, process = None, None
        try:
            with self.database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute("SELECT * FROM capture_jobs WHERE id=?", (job_id,)).fetchone()
                if row["status"] != "queued":
                    return
                if self.closing.is_set() or stop.is_set():
                    connection.execute("UPDATE capture_jobs SET status='cancelled', end_reason='cancelled', finished_at=? WHERE id=?", (time.time(), job_id))
                    return
                capture_id = str(uuid4())
                raw_path = f"captures/{capture_id}.pcapng"
                connection.execute("INSERT INTO captures (id,import_id,filename,source_type,source_label,interface,local_ips,local_ip_status,raw_path,file_size,created_at,status) "
                                   "VALUES (?,?,?,'live',?,?,?,?,?,0,?,'queued')",
                                   (capture_id, str(uuid4()), f"capture-{job_id[:8]}.pcapng", row["source_label"] or row["profile"],
                                    row["interface"], row["local_ips"], row["local_ip_status"], raw_path, time.time()))
                connection.execute("UPDATE capture_jobs SET status='capturing', capture_id=?, started_at=? WHERE id=?", (capture_id, time.time(), job_id))
            target = self.settings.data_dir / raw_path
            # Leave enough room for the final snaplen-limited frame and pcapng metadata.
            snaplen = min(65535, row["max_bytes"] // 4)
            size_kib = max(1, (row["max_bytes"] - snaplen - 8192) // 1024)
            command = [self.settings.dumpcap_path, "-q", "-n", "-i", row["interface"], "-s", str(snaplen),
                       "-a", f"duration:{row['duration_seconds']}", "-a", f"filesize:{size_kib}", "-w", str(target)]
            bpf = self.settings.capture_profiles[row["profile"]]
            if bpf:
                command += ["-f", bpf]
            options = {}
            if os.name == "nt":
                options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
                info = subprocess.STARTUPINFO()
                info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                info.wShowWindow = subprocess.SW_HIDE
                options["startupinfo"] = info
            with tempfile.TemporaryFile() as stderr:
                process = self.process_factory(command, stdout=subprocess.DEVNULL, stderr=stderr, **options)
                deadline = time.monotonic() + row["duration_seconds"] + 10
                reason = "duration"
                while process.poll() is None:
                    if stop.wait(.1) or self.closing.is_set():
                        reason = "stopped"
                        self._stop_owned(process)
                        break
                    if time.monotonic() > deadline:
                        self._stop_owned(process)
                        raise APIError(504, "CAPTURE_TIMEOUT", "dumpcap 未在限定时间结束")
                if process.returncode and reason != "stopped":
                    stderr.seek(0)
                    text = stderr.read(4096).decode("utf-8", errors="replace").strip()
                    raise APIError(503, "CAPTURE_PROCESS_FAILED", f"dumpcap 采集失败：{text}")
            if not target.is_file():
                raise APIError(500, "CAPTURE_FILE_MISSING", "采集工具未生成抓包文件")
            size = target.stat().st_size
            if size > row["max_bytes"]:
                raise APIError(413, "CAPTURE_FILE_TOO_LARGE", "采集文件超过本次容量上限")
            if reason != "stopped" and size >= size_kib * 1000:
                reason = "size_limit"
            with self.database.storage_lock, self.database.connect() as connection:
                connection.execute("UPDATE captures SET file_size=? WHERE id=?", (size, capture_id))
                connection.execute("UPDATE capture_jobs SET status='analyzing', end_reason=? WHERE id=?", (reason, job_id))
            self.imports.submit(capture_id, raw_path, json.loads(row["local_ips"])).result()
            with self.database.connect() as connection:
                capture = connection.execute("SELECT * FROM captures WHERE id=?", (capture_id,)).fetchone()
                connection.execute("UPDATE capture_jobs SET status=?, finished_at=?, error_code=?, error_message=? WHERE id=?",
                                   (capture["status"], time.time(), capture["error_code"], capture["error_message"], job_id))
        except Exception as error:
            logger.exception("Capture job failed: %s", job_id)
            code, message = (error.code, error.message) if isinstance(error, APIError) else ("CAPTURE_FAILED", "采集失败，请检查工具和网卡权限")
            with self.database.connect() as connection:
                connection.execute("UPDATE capture_jobs SET status='failed', finished_at=?, error_code=?, error_message=? WHERE id=?",
                                   (time.time(), code, message, job_id))
                if capture_id:
                    self.database.storage.register_asset(connection, capture_id)
                    connection.execute("UPDATE captures SET status='failed', packet_index_status='unavailable', error_code=?, error_message=? WHERE id=?",
                                       (code, message, capture_id))
        finally:
            if process is not None and process.poll() is None:
                self._stop_owned(process)
            with self.lock:
                self.stops.pop(job_id, None)
