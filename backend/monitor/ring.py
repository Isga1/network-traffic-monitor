"""Run a bounded dumpcap ring and record coverage through finalization."""

import json
import logging
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from uuid import uuid4

from ..http_utils import utc
from ..storage.sqlite_writer import busy
from .capture import CaptureService
from .coverage import CoverageBusy, CoverageRecorder
from .segments import PENDING_SEGMENTS

logger = logging.getLogger(__name__)


class RingCaptureMixin:
    """Own the running process, coverage recorder and closed-file reader."""

    def _stopping(self, job_id, control, root, statistics):
        exited = control.setdefault("exited_at", time.time())
        statistics["process_exited_at"] = utc(exited)
        paths = list(root.glob("*.pcapng"))
        statistics["ring_files_at_stop"] = len(paths)
        with self.database.connect() as c:
            statistics["unregistered_at_stop"] = sum(
                c.execute("SELECT 1 FROM monitor_segments WHERE monitor_id=? AND source_path=?",
                          (job_id, path.relative_to(self.settings.data_dir).as_posix())).fetchone() is None
                for path in paths
            )
            statistics["pending_at_stop"] = c.execute(
                f"SELECT COUNT(*) FROM monitor_segments WHERE monitor_id=? AND {PENDING_SEGMENTS}", (job_id,)
            ).fetchone()[0]
            c.execute("UPDATE monitor_jobs SET status='stopping',tool_statistics=? WHERE id=?",
                      (json.dumps(statistics), job_id))

    def _run(self, job_id, control):
        try:
            self._capture(job_id, control)
        except Exception:
            # If even the final status cannot be written, leave all durable
            # transfers and the ring reservation for recovery after restart.
            logger.exception("Monitor finalization failed: %s", job_id)
            control["finalization_failed"] = True
            self.storage.performance.count("capture", "finalization_failed")
        finally:
            if control.pop("replay_needed", False) and not control.get("finalization_failed") and not self.closing:
                control["retry_at"] = time.monotonic() + 2
            control["stop"].set()
            control["done"].set()

    def _capture(self, job_id, control):
        process = None
        reader = None
        recorder = None
        run_id = uuid4()
        statistics = dict(source="dumpcap_summary", run_id=str(run_id), available=False,
                          received=None, dropped=None, estimated=False)
        last_alive_at = time.time()
        capture_stopped_at = None
        reservation = f"ring-{job_id}"
        pool = control["pool"]
        last_safety_check = 0.0
        root = self.settings.data_dir / "rings" / job_id
        root.mkdir(exist_ok=True)

        try:
            row = self.get(job_id)
            auto_addresses = self._automatic_addresses(row)
            address_refresh = None
            slots = self.settings.monitor_queue_size + 3
            if any(root.glob("*.pcapng")):
                control["reason"] = "pending_recovery"
                return
            # CoverageRecorder snapshots addresses when it first sees a file.
            # On resume, resolve them before dumpcap can open the first file.
            if auto_addresses and json.loads(row["local_ip_status"] or "{}").get("reason") == "address_refresh_pending":
                self._refresh_addresses(job_id, row["interface"], control["stop"])
            next_address_refresh = self._next_address_refresh(time.monotonic())
            budget = slots * self.settings.monitor_segment_bytes
            if not self.storage.reserve(
                reservation, job_id, "ring", f"rings/{job_id}/", budget
            ):
                control["reason"] = "storage_pressure"
                return
            if control["stop"].is_set():
                return
            size_kib = max(
                1, (self.settings.monitor_segment_bytes - 65536 - 4096) // 1024
            )
            prefix = f"segment_{run_id.hex}"
            command = [
                self.settings.dumpcap_path,
                "-q",
                "-n",
                "-i",
                row["interface"],
                "-s",
                "65535",
                "-b",
                f"duration:{self.settings.monitor_segment_seconds}",
                "-b",
                f"filesize:{size_kib}",
                "-b",
                f"files:{slots}",
                "-b",
                "printname:stdout",
                "-w",
                str(root / f"{prefix}.pcapng"),
            ]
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
                launched_at = time.time()
                statistics["launched_at"] = utc(launched_at)
                process = self.process_factory(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=stderr,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    **options,
                )
                recorder = CoverageRecorder(
                    self.database, job_id, root, prefix, str(run_id), launched_at, unfiltered=not bpf
                )
                recorder.poll()
                with self.database.connect() as connection:
                    connection.execute(
                        "UPDATE monitor_jobs SET status='running',started_at=COALESCE(started_at,?),epoch_started_at=?,"
                        "tool_statistics=?,process_starts=process_starts+1 WHERE id=?",
                        (launched_at, launched_at, json.dumps(statistics), job_id),
                    )

                def read_closed():
                    try:
                        for line in process.stdout:
                            candidate = Path(line.strip()).resolve()
                            if (
                                candidate.parent != root.resolve()
                                or not candidate.name.startswith("segment_")
                                or candidate.suffix != ".pcapng"
                            ):
                                continue
                            recorder.closed(candidate)
                            # The notification may arrive after a slot was
                            # overwritten. Check even while draining, when
                            # there may be no durable 'writing' row to find.
                            if not candidate.is_file():
                                self._lost(job_id, candidate)
                                control["reason"] = control["reason"] or "segment_missing"
                                control["stop"].set()
                                continue
                            if self.closing or control["stop"].is_set():
                                continue
                            if adaptive := control.get("adaptive"):
                                adaptive.arrival(time.monotonic())
                            if not pool.acquire(blocking=False):
                                if adaptive:
                                    adaptive.pressure("queue_pressure")
                                control["reason"] = control["reason"] or "queue_pressure"
                                control["stop"].set()
                                continue
                            self._receive(job_id, candidate, reservation, control)
                    except Exception as error:
                        logger.exception("Closed-file notification failed: %s", job_id)
                        blocked = isinstance(error, sqlite3.OperationalError) and busy(error)
                        control["reason"] = "coverage_write_busy" if blocked else "notification_failed"
                        control["stop"].set()
                    finally:
                        process.stdout.close()

                reader = threading.Thread(
                    target=read_closed, name="dumpcap-closed", daemon=True
                )
                reader.start()
                while process.poll() is None:
                    last_alive_at = time.time()
                    recorder.poll()
                    if control["stop"].wait(0.2) or self.closing:
                        control["reason"] = control["reason"] or "service_restart"
                        capture_stopped_at = time.time()
                        CaptureService._stop_owned(process)
                        break
                    now = time.monotonic()
                    if auto_addresses and now >= next_address_refresh and (address_refresh is None or address_refresh.done()):
                        if address_refresh and address_refresh.exception():
                            logger.warning("Monitor address refresh failed: %s", job_id, exc_info=address_refresh.exception())
                        address_refresh = self.address_worker.submit(self._refresh_addresses, job_id, row["interface"], control["stop"])
                        next_address_refresh = self._next_address_refresh(now)
                    if now - last_safety_check >= 0.2:
                        last_safety_check = now
                        if not self.storage.disk()["safe"]:
                            self.storage.request_maintenance()
                            control["reason"] = control["reason"] or "disk_watermark"
                            control["stop"].set()
                        else:
                            accounted = self.storage.usage()["accounted_bytes"]
                            quota = self.settings.raw_quota_bytes
                            if accounted > quota:
                                self.storage.request_maintenance()
                                control["reason"] = control["reason"] or "storage_pressure"
                                control["stop"].set()
                            elif accounted + self.settings.monitor_segment_bytes > quota and (adaptive := control.get("adaptive")):
                                adaptive.pressure("storage_pressure")
                statistics["stop_requested_at"] = utc(capture_stopped_at)
                self._stopping(job_id, control, root, statistics)
                reader.join()
                recorder.finish(
                    confirmed=process.returncode == 0,
                    ended_at=capture_stopped_at or last_alive_at,
                )
                stderr.seek(0)
                diagnostic = stderr.read(1024 * 1024).decode("utf-8", "replace")
                match = re.search(
                    r"Packets received/dropped on interface.*?:\s*(\d+)\s*/\s*(\d+)",
                    diagnostic,
                )
                if match:
                    statistics.update(
                        available=True, received=int(match[1]), dropped=int(match[2])
                    )
                with self.database.connect() as connection:
                    connection.execute(
                        "UPDATE monitor_jobs SET tool_statistics=?,status='stopping' WHERE id=?",
                        (json.dumps(statistics), job_id),
                    )
                if process.returncode and not control["reason"]:
                    control["reason"] = "process_exit"
        except (CoverageBusy, sqlite3.OperationalError) as error:
            logger.exception("Monitor write failed: %s", job_id)
            control["reason"] = "coverage_write_busy" if isinstance(error, CoverageBusy) or busy(error) else "process_failed"
        except Exception:
            logger.exception("Monitor failed: %s", job_id)
            control["reason"] = "process_failed"
        finally:
            if process:
                if process.poll() is None:
                    capture_stopped_at = time.time()
                CaptureService._stop_owned(process)
                if "exited_at" not in control:
                    statistics["stop_requested_at"] = utc(capture_stopped_at)
                    self._stopping(job_id, control, root, statistics)
            if reader and reader.is_alive():
                reader.join()
            if recorder:
                try:
                    recorder.finish(confirmed=False, ended_at=capture_stopped_at or last_alive_at)
                except Exception:
                    logger.exception("Unconfirmed capture boundary: %s", job_id)
                    control["reason"] = "coverage_failed"
                    with self.database.connect() as c:
                        c.execute("UPDATE monitor_segments SET coverage_source='unconfirmed' WHERE capture_run_id=? AND coverage_end IS NULL",
                                  (recorder.run_id,))
                        c.execute("UPDATE monitor_capture_runs SET status='interrupted',ended_at=observed_until WHERE id=?",
                                  (recorder.run_id,))
                statistics["heartbeat_retries"] = recorder.busy_count
            try:
                self._settle_ring(job_id, root)
                if not self.closing:
                    for path in sorted(root.glob("*.pcapng")):
                        pool.acquire()
                        if control.get("replay_needed"):
                            pool.release()
                            break
                        self._receive(job_id, path, reservation, control, draining=True)
                if not any(root.glob("*.pcapng")):
                    self.storage.release(reservation)
                    if recorder:
                        with self.database.connect() as connection:
                            lost = connection.execute(
                                "UPDATE monitor_segments SET status='failed',error='source_missing' "
                                "WHERE capture_run_id=? AND status='writing'",
                                (recorder.run_id,),
                            ).rowcount
                            if lost:
                                connection.execute(
                                    "UPDATE monitor_jobs SET lost_segments=lost_segments+? WHERE id=?",
                                    (lost, job_id),
                                )
                        if lost:
                            self.event(job_id, "segment_missing", f"{lost} 个环形分段未能接收", time.time())
            except Exception:
                logger.exception("Could not drain ring: %s", job_id)
                control["reason"] = control["reason"] or "segment_failed"
            for _ in range(self.settings.monitor_queue_size + 1):
                pool.acquire()
            reason = control["reason"] or "process_exit"
            status = (
                "completed"
                if reason == "user_stop"
                else "interrupted" if reason == "service_restart" else "paused"
            )
            adaptive = control.get("adaptive")
            if adaptive and reason in ("storage_pressure", "disk_watermark", "coverage_write_busy"):
                adaptive.pressure(reason)
            drained_at = time.time()
            if "exited_at" in control:
                statistics["drained_at"] = utc(drained_at)
                statistics["drain_ms"] = round(max(0, drained_at - control["exited_at"]) * 1000, 3)
            with self.database.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                if adaptive:
                    self._save_adaptive(connection, job_id, adaptive.status())
                if recorder:
                    run = connection.execute("SELECT started_at,ended_at FROM monitor_capture_runs WHERE id=?",
                                             (recorder.run_id,)).fetchone()
                    if run:
                        statistics.update(coverage_started_at=utc(run[0]), coverage_ended_at=utc(run[1]))
                        if run[0] is not None:
                            gap = connection.execute("""SELECT started_at FROM monitor_events
                                WHERE monitor_id=? AND kind='gap' AND ended_at=? ORDER BY id DESC LIMIT 1""",
                                                     (job_id, run[0])).fetchone()
                            if gap:
                                statistics["resume_gap_ms"] = round(max(0, run[0] - gap[0]) * 1000, 3)
                if status != "completed":
                    connection.execute("""INSERT INTO monitor_events(monitor_id,kind,message,started_at)
                        SELECT ?,'gap',?,? WHERE NOT EXISTS(
                            SELECT 1 FROM monitor_events WHERE monitor_id=? AND kind='gap' AND ended_at IS NULL)""",
                                       (job_id, f"采集已暂停，原因 {reason}", capture_stopped_at or last_alive_at, job_id))
                connection.execute(
                    "UPDATE monitor_jobs SET status=?,pause_reason=?,stopped_at=?,tool_statistics=?,"
                    "queue_pauses=queue_pauses+? WHERE id=?",
                    (status, None if status == "completed" else reason, drained_at,
                     json.dumps(statistics) if process else None, int(reason == "queue_pressure"), job_id),
                )
