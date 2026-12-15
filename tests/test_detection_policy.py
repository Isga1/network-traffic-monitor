import json
import time
import zlib
from uuid import uuid4

from backend.detection_features import for_capture, store_features
from backend.http_utils import utc
from backend.monitor_coverage import CoverageRecorder


def capsule(rows, missing=()):
    return zlib.compress(json.dumps({
        "rows": rows, "missing": list(missing), "confirm_timeouts": True,
        "visibility": {"tcp_without_flags": 0},
    }).encode())


def monitor(db, base, segments):
    job_id = str(uuid4())
    with db.connect() as c:
        c.execute("""INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at)
                     VALUES (?,?,'{}','lo','all','["10.0.0.2"]','','completed',?)""", (job_id, str(uuid4()), time.time()))
        for index, (start, end, rows, missing) in enumerate(segments, 1):
            capture = str(uuid4())
            c.execute("""INSERT INTO captures(id,import_id,filename,status,file_size,created_at,monitor_id,segment_index,
                         start_time,end_time,local_ips,metadata_available,packet_index_status)
                         VALUES (?,?,'fixture','completed',0,?,?,?,?,?,'["10.0.0.2"]',0,'unavailable')""",
                      (capture, str(uuid4()), time.time(), job_id, index, base+start, base+end))
            c.execute("""INSERT INTO monitor_segments(id,monitor_id,sequence,capture_id,source_path,status,closed_at,
                         coverage_start,coverage_end,coverage_source)
                         VALUES (?,?,?,?,?,'completed',?,?,?,'file_birthtime')""",
                      (str(uuid4()), job_id, index, capture, capture, time.time(), base+start, base+end))
            store_features(c, capture, capsule(rows, missing))
    return f"/api/v1/analysis/monitors/{job_id}/events"


def rule(client, metric, threshold=2, **policy):
    response = client.post("/api/v1/detection/rules", json={
        "name": metric, "metric": metric, "threshold": threshold, "window_seconds": 10,
        "severity": "info", "policy": {"minimum_samples": 2, **policy},
    })
    assert response.status_code == 201, response.text
    return response.json()


def test_cross_segment_lifecycle_evidence_and_read_only_backtest(client):
    base = 100
    traffic = [
        [base + t, "198.51.100.9", "10.0.0.2", 40000+t, port, "inbound", 2]
        for t, port in [(1, 80), (7, 81), (11, 80), (12, 81), (21, 80), (22, 81), (41, 80), (42, 81)]
    ]
    db = client.app.state.database
    root = monitor(db, base, [
        (0, 5, {"tcp": traffic[:1]}, ()),
        (5, 25, {"tcp": traffic[1:6]}, ()),
        (25, 55, {"tcp": traffic[6:]}, ()),
    ])
    config = rule(client, "port_scan", duration_seconds=20, recovery_seconds=10, escalate_after_seconds=30, suppress_seconds=60)
    rule(client, "http_path_scan")
    selection = {"start": utc(base), "end": utc(base+50)}
    preview = client.post(root + "/evaluate", json={**selection, "dry_run": True})
    assert preview.status_code == 200, preview.text
    reports = {report["metric"]: report for report in preview.json()["evaluation_rules"]}
    assert reports["port_scan"]["actions"] == {"opened": 1, "hit": 1, "recovered": 1, "suppressed": 1}
    assert reports["http_path_scan"]["status"] == "not_evaluable"
    assert reports["http_path_scan"]["unavailable"] == {"plaintext_http_unavailable": 5}
    assert client.get(root).json()["total"] == 0
    with db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM detection_policy_states").fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM detection_evaluations").fetchone()[0] == 0

    result = client.post(root + "/evaluate", json=selection)
    assert result.status_code == 200, result.text
    page = client.get(root).json()
    event, = page["items"]
    assert event["status"] == "recovered"
    assert event["recovered_at"] == utc(base+40)
    assert event["severity"] == "warning"
    assert event["started_at"] == utc(base)
    assert event["peak"] == 2
    assert event["suppressed_windows"] == 1
    assert event["rule_revision"] == config["revision"]
    assert event["policy_snapshot"]["duration_seconds"] == 20
    assert event["observation"]["examples"] == [80, 81]
    assert event["evidence"]["metadata"] == 0
    assert event["observation"]["capture_ids"]
    assert client.post(root + "/evaluate", json=selection).json()["changed_windows"] == 0
    assert page["evaluation_range"] == selection


def test_rate_needs_baseline_and_gaps_do_not_count_as_zero(client):
    base = 100
    rows = [[base+t, "unknown", 10 if t < 30 else 100, 0] for t in range(40)]
    root = monitor(client.app.state.database, base, [
        (0, 40, {"rates": rows}, ()),
        (50, 70, {"rates": []}, ("rates",)),
    ])
    rule(client, "pps_spike", threshold=60, baseline_multiplier=3, recovery_seconds=10)
    response = client.post(root + "/evaluate", json={"start": utc(base+30), "end": utc(base+70)})
    assert response.status_code == 200, response.text
    result, = response.json()["evaluation_rules"]
    assert result["status"] == "partial"
    assert result["unavailable"] == {"coverage": 1, "features": 2}
    assert result["actions"] == {"opened": 1}
    event, = client.get(root).json()["items"]
    assert event["observation"]["baseline"] == 10
    assert event["peak"] == 100
    assert event["recovered_at"] is None


def test_preset_install_preserves_existing_settings(client):
    listing = client.get("/api/v1/detection/presets").json()
    assert {item["id"] for item in listing["items"]} == {"public", "web", "enterprise"}
    assert client.post("/api/v1/detection/presets/web").json()["created"] == 8
    rules = client.get("/api/v1/detection/rules").json()["items"]
    row = next(item for item in rules if item["metric"] == "http_path_scan")
    body = {key: row[key] for key in ("name", "metric", "threshold", "window_seconds", "severity", "enabled", "policy")}
    body["threshold"] += 1
    body["policy"]["whitelist"] = ["192.0.2.3", "2001:db8::/48"]
    revision = client.put(f"/api/v1/detection/rules/{row['id']}", json=body)
    assert revision.status_code == 200, revision.text
    assert client.post("/api/v1/detection/presets/web").json()["created"] == 0
    actual = next(item for item in client.get("/api/v1/detection/rules").json()["items"] if item["id"] == row["id"])
    assert actual["threshold"] == body["threshold"]
    assert actual["revision"] == 2
    assert actual["policy"]["whitelist"] == ["192.0.2.3/32", "2001:db8::/48"]


def test_http_requires_correlated_plaintext_responses(client):
    base = 100
    evidence = []
    for stamp, sport, path, response in ((101, 41001, "a", 404), (102, 41002, "b", None), (103, 41003, "b", 403)):
        endpoint = ("198.51.100.9", "10.0.0.2", sport, 80, "inbound")
        evidence.append([stamp, *endpoint, path, None, stamp])
        if response:
            evidence.append([stamp, *endpoint, None, response, stamp+2])
    root = monitor(client.app.state.database, base, [(0, 12, {"http": evidence}, ())])
    rule(client, "http_path_scan", scope={"direction": "inbound"}, minimum_failure_ratio=.6)
    body = {"start": utc(base), "end": utc(base+10), "dry_run": True}
    preview = client.post(root + "/evaluate", json=body).json()
    hit, = preview["preview"]
    assert hit["examples"] == ["a", "b"]
    assert hit["samples"] == 3 and hit["confirmed"] == 2 and hit["failure_ratio"] == 2 / 3
    excluded = {"name": "HTTP", "metric": "http_path_scan", "threshold": 2, "window_seconds": 10,
                "policy": {"minimum_samples": 2, "whitelist": ["198.51.100.0/24"]}}
    response = client.post(root + "/evaluate", json={**body, "rules": [excluded]}).json()
    assert response["preview"] == []


def test_offline_summary_backtests_packet_time_without_l2(client, baseline):
    with baseline.open("rb") as source:
        response = client.post("/api/v1/imports", files={"file": (baseline.name, source)},
                               data={"analysis_mode": "summary", "local_ips": ["172.18.19.4"]})
    assert response.status_code == 202, response.text
    import_id = response.json()["import_id"]
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        batch = client.get(f"/api/v1/imports/{import_id}").json()
        if batch["status"] == "completed":
            break
        assert batch["status"] != "failed", batch
        time.sleep(.03)
    assert batch["status"] == "completed"
    capture_id = batch["capture_id"]
    root = f"/api/v1/captures/{capture_id}"
    assert client.get(root).json()["packet_index_status"] != "ready"
    profiles = client.get("/api/v1/detection/presets").json()["items"]
    web = next(profile for profile in profiles if profile["id"] == "web")
    report = client.post(root + "/events/evaluate", json={"dry_run": True, "rules": web["rules"]})
    assert report.status_code == 200, report.text
    result = report.json()
    assert result["visibility"]["encrypted_web"] > 0
    assert result["changed_windows"] == 0
    policies = {item["metric"]: item for item in result["evaluation_rules"]}
    assert policies["port_scan"]["evaluated_windows"] > 0
    assert policies["http_path_scan"]["status"] == "not_evaluable"
    assert policies["pps_spike"]["unavailable"]["baseline"] >= 1


def test_rate_recovery_uses_trigger_baseline(client):
    base = 100
    rows = [[base+t, "unknown", 100 if 30 <= t < 80 else 10, 0] for t in range(90)]
    root = monitor(client.app.state.database, base, [(0, 90, {"rates": rows}, ())])
    rule(client, "pps_spike", threshold=60, baseline_multiplier=3, recovery_seconds=10)
    result = client.post(root + "/evaluate", json={"start": utc(base+30), "end": utc(base+90)})
    assert result.status_code == 200, result.text
    report, = result.json()["evaluation_rules"]
    assert report["actions"] == {"opened": 1, "hit": 4, "recovered": 1}
    event, = client.get(root).json()["items"]
    assert event["observation"]["baseline"] == 10
    assert event["recovered_at"] == utc(base+90)


def test_timeout_eligibility_uses_original_capture_run(client, tmp_path):
    db = client.app.state.database
    root = monitor(db, 100, [(0, 20, {}, ())])
    job_id = root.split("/")[-2]
    with db.read() as c:
        capture_id = c.execute("SELECT capture_id FROM monitor_segments WHERE monitor_id=?", (job_id,)).fetchone()[0]
    assert not for_capture(db, capture_id).confirm_timeouts

    for unfiltered in (False, True):
        run_id = str(uuid4())
        CoverageRecorder(db, job_id, tmp_path, "fixture", run_id, 100, unfiltered=unfiltered)
        with db.connect() as c:
            c.execute("UPDATE monitor_segments SET capture_run_id=? WHERE capture_id=?", (run_id, capture_id))
        assert for_capture(db, capture_id).confirm_timeouts is unfiltered
