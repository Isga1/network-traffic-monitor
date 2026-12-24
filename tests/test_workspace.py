import json
import sqlite3
import time
from contextlib import contextmanager
from uuid import uuid4

from backend.monitor.monitor import publish_segment
from backend.analysis.ip import IPQuery, aggregate_ips
from backend.monitor.stats import Window
from backend.analysis.workspace import MonitorScope
from conftest import frame, import_file, write_pcap


def session(client, tmp_path, local_ips=("10.0.0.1",)):
    job_id = str(uuid4())
    with client.app.state.database.connect() as c:
        c.execute(
            "INSERT INTO monitor_jobs (id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at) VALUES (?,?,'{}','test0','all','[\"10.0.0.1\"]','Unified','completed',?)",
            (job_id, str(uuid4()), time.time()),
        )
    captures = []
    for i, records in enumerate(
        (
            [(100.0, frame(), None), (101.0, frame(flags=16), None)],
            [
                (110.0, frame(), None),
                (
                    111.0,
                    frame(
                        source="10.0.0.2",
                        destination="10.0.0.1",
                        source_port=443,
                        destination_port=50000,
                        flags=16,
                    ),
                    None,
                ),
            ],
        )
    ):
        capture = import_file(
            client, write_pcap(tmp_path / f"{i}.pcap", records), local_ips=local_ips
        )["capture_id"]
        captures.append(capture)
        with client.app.state.database.connect() as c:
            c.execute(
                "UPDATE captures SET monitor_id=?,segment_index=? WHERE id=?",
                (job_id, i + 1, capture),
            )
            c.execute(
                "INSERT INTO monitor_segments (id,monitor_id,sequence,capture_id,source_path,status,closed_at) VALUES (?,?,?,?,?,'parsing',?)",
                (str(uuid4()), job_id, i + 1, capture, capture, time.time()),
            )
            publish_segment(c, capture)
    return job_id, captures


def test_temporary_monitor_ips_bypass_rollups_and_isolate_cached_ranges(client, tmp_path):
    job, captures = session(client, tmp_path, local_ips=())
    root = f"/api/v1/analysis/monitors/{job}/insights"
    original = client.get(root).raise_for_status().json()
    assert original["total_packet_count"] == original["unassigned_packet_count"] == 4
    assert original["remote_hosts"] == original["remote_ports"] == []
    params = {"temporary_local_ips": "10.0.0.1"}
    preview = client.get(root, params=params).raise_for_status().json()
    assert preview["remote_packet_count"] == 4 and preview["distribution"] == original["distribution"]
    assert preview["remote_hosts"][0]["name"] == "10.0.0.2"
    assert preview["remote_ports"][0]["name"] == "TCP/443"
    swapped = client.get(root, params={"temporary_local_ips": "10.0.0.2"}).raise_for_status().json()
    assert swapped["remote_hosts"][0]["name"] == "10.0.0.1"
    assert swapped["remote_ports"][0]["name"] == "TCP/50000"
    query = {**params, "direction": "outbound", "protocol": "tcp", "ip_side": "remote",
             "ip": "10.0.0.2", "port": 443, "start": "1970-01-01T00:01:41Z"}
    filtered = client.get(root, params=query).raise_for_status().json()
    assert filtered["total_packet_count"] == filtered["remote_packet_count"] == 2
    assert client.get(root).json() == original
    with client.app.state.database.connect() as c:
        c.execute("UPDATE captures SET packet_index_status='unavailable' WHERE id=?", (captures[0],))
    partial = client.get(root, params=params).raise_for_status().json()
    assert partial["total_packet_count"] == 2 and partial["participation"]["missing_count"] == 1
    with client.app.state.database.connect() as c:
        c.execute("UPDATE captures SET packet_index_status='unavailable' WHERE id=?", (captures[1],))
    assert client.get(root, params=params).status_code == 410
    assert client.get(root).json()["total_packet_count"] == 4


def test_history_reads_published_counters_and_retention_without_analysis(client, tmp_path, monkeypatch):
    job, captures = session(client, tmp_path)
    physical = import_file(client, write_pcap(tmp_path / "physical.pcap", [(105, frame(), None)] * 3))["capture_id"]
    db, storage = client.app.state.database, client.app.state.storage
    assert storage.convert(captures[1], "truncate")
    with db.connect() as c:
        asset = c.execute("SELECT * FROM storage_assets WHERE capture_id=? AND layer='L0'", (captures[1],)).fetchone()
    assert storage._delete(asset, "test")
    with db.connect() as c:
        c.execute("UPDATE monitor_jobs SET status='paused',started_at=98,latest_closed_at=115 WHERE id=?", (job,))
        c.execute("UPDATE captures SET metadata_available=0,packet_index_status='unavailable' WHERE id=?", (captures[0],))
        c.execute("DELETE FROM packets WHERE capture_id=?", (captures[0],))
        c.execute("DELETE FROM flows WHERE capture_id=?", (captures[0],))
        version = c.execute("SELECT data_version FROM monitor_jobs WHERE id=?", (job,)).fetchone()[0]
        raw_bytes = c.execute("SELECT SUM(size) FROM storage_assets WHERE capture_id IN (?,?)", captures).fetchone()[0]

    def disallow_detail(*_args, **_kwargs):
        raise AssertionError("history must not construct a monitor analysis scope")

    original_read = db.read

    @contextmanager
    def guarded_read():
        def authorizer(action, table, *_unused):
            if action == sqlite3.SQLITE_READ and table in {"packets", "flows", "monitor_buckets", "monitor_events", "alerts"}:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        with original_read() as connection:
            connection.set_authorizer(authorizer)
            yield connection

    with monkeypatch.context() as scoped:
        scoped.setattr(MonitorScope, "__init__", disallow_detail)
        scoped.setattr(db, "read", guarded_read)
        params = {"include_monitors": "true", "sort": "packet_count", "order": "desc", "limit": 1}
        first = client.get("/api/v1/captures", params=params)
        assert first.status_code == 200, first.text
        assert all(key in first.headers["Server-Timing"] for key in ("history_sql;dur=", "task_summary;dur=", "serialize;dur="))
        result = first.json()
        assert result["total"] == 2 and result["sort"] == "packet_count"
        assert result == client.get("/api/v1/history", params=params).json()
        item = result["items"][0]
        assert item["capture_id"] == job and item["monitor_status"] == "paused" and item["data_version"] == version
        assert item["monitor_started_at"] == "1970-01-01T00:01:38Z" and item["latest_closed_at"] == "1970-01-01T00:01:55Z"
        assert item["count_basis"] == "cumulative_published_segments" and item["processed_segments"] == 2
        assert item["total_packet_count"] == 4 and item["total_byte_count"] == 4 * len(frame())
        assert item["flow_count"] is None and item["analyzed_packet_count"] is None and "coverage" not in item
        assert item["raw_available"] and not item["metadata_available"]
        assert item["retained"] == {
            "segments": 2, "packet_index_segments": 1, "packet_index_packets": 2,
            "packet_index_frame_bytes": 2 * len(frame()), "full_raw_segments": 1,
            "truncated_raw_segments": 1, "raw_file_bytes": raw_bytes,
            "aggregate_only_segments": 1, "unavailable_statistics_segments": 0,
        }
        second = client.get("/api/v1/captures", params={**params, "offset": 1}).json()["items"][0]
        assert second["capture_id"] == physical and second["flow_count"] == 1 and "retained" not in second
        assert client.get("/api/v1/history?sort=file_size&order=asc&limit=1").json()["items"][0]["capture_id"] == physical
        assert client.get("/api/v1/captures?include_segments=true").json()["total"] == 3

    detailed = client.get("/api/v1/analysis/monitors/" + job).json()
    assert detailed["flow_count"] == 1 and detailed["coverage"]["partial_metadata"]
    with db.connect() as c:
        c.execute("DELETE FROM monitor_statistics WHERE segment_id=(SELECT id FROM monitor_segments WHERE capture_id=?)", (captures[0],))
    updated = next(x for x in client.get("/api/v1/history").json()["items"] if x["capture_id"] == job)
    assert updated["retained"]["unavailable_statistics_segments"] == 1
    assert updated["total_packet_count"] == 4 and updated["data_version"] > version


def test_unified_queries_physical_identity_filters_and_no_zero_fill(client, tmp_path):
    job, captures = session(client, tmp_path)
    root = "/api/v1/analysis/monitors/" + job
    summary = client.get(root).json()
    assert summary["total_packet_count"] == 4 and summary["flow_count"] == 1, summary
    assert client.get("/api/v1/captures").json()["total"] == 0
    history = client.get("/api/v1/captures?include_monitors=true").json()
    assert history["total"] == 1 and history["items"][0]["analysis_kind"] == "monitor"
    assert history["items"][0]["analysis_statistics_available"] and history["items"][0]["flow_count"] is None
    packets = client.get(root + "/packets?limit=3").json()
    assert [(p["capture_id"], p["packet_id"]) for p in packets["items"]] == [
        (captures[0], 1),
        (captures[0], 2),
        (captures[1], 1),
    ]
    assert (
        client.get(root + "/packets?offset=3").json()["items"][0]["capture_id"]
        == captures[1]
    )
    selected = client.get(
        root + "/packets?start=1970-01-01T00:01:41Z&end=1970-01-01T00:01:50Z"
    ).json()
    assert selected["total"] == 1 and selected["items"][0]["packet_id"] == 2
    flows = client.get(root + "/flows").json()["items"]
    assert len(flows) == 1 and flows[0]["packet_count"] == 4
    assert flows[0]["a_to_b_packets"] == 3 and flows[0]["b_to_a_packets"] == 1
    window = client.get(
        root + "/flows", params={"start": "1970-01-01T00:01:41Z", "end": "1970-01-01T00:01:51Z"}
    ).json()
    assert window["count_scope"] == "window" and window["items"][0]["packet_count"] == 2
    sorted_page = client.get(root + "/packets?sort=timestamp&order=desc&limit=1&offset=1").json()
    assert sorted_page["total"] == 4 and sorted_page["items"][0]["capture_id"] == captures[1]
    assert sorted_page["items"][0]["packet_id"] == 1 and sorted_page["sort"] == "timestamp"
    assert (
        client.get(root + "/packets", params={"flow_id": flows[0]["flow_id"]}).json()[
            "total"
        ]
        == 4
    )
    assert client.get(root + "/packets?direction=inbound").json()["total"] == 1
    insight = client.get(root + "/insights?top_n=1&metric=packets").json()
    assert (
        insight["total_packet_count"] == 4
        and sum(x["packet_count"] for x in insight["distribution"]) == 4
    ), insight
    points = client.get(root + "/traffic").json()["items"]
    assert len(points) == 4 and sum(p["packet_count"] for p in points) == 4
    for capture in captures:
        raw = client.get("/api/v1/captures/" + capture + "/packets/1/bytes")
        assert raw.status_code == 200 and raw.content == frame()


def test_cross_segment_ip_counts_dedupe_five_tuple_and_drill_exact_window(client, tmp_path):
    job, _ = session(client, tmp_path)
    root = f"/api/v1/analysis/monitors/{job}"
    notes = client.put("/api/v1/address-book", json={"address": "10.0.0.2", "note": "<script>memo</script>", "trust": "trusted"})
    assert notes.status_code == 200
    body = {"start": "1970-01-01T00:01:41Z", "end": "1970-01-01T00:01:52Z", "trust": "trusted"}
    result = client.post(root + "/ips/query", json=body).json()
    ip = result["items"][0]
    assert result["total"] == 1 and ip["packet_count"] == 3 and ip["flow_count"] == 1
    assert client.post(root + "/ips/query", json={**body, "min_packets": 4}).json()["total"] == 0
    assert ip["inbound_packets"] == 1 and ip["outbound_packets"] == 2
    assert ip["address_notes"][ip["ip"]]["note"] == "<script>memo</script>"
    drill = {k: body[k] for k in ("start", "end")}
    packets = client.get(root + "/packets", params={**drill, "ip": ip["ip"], "ip_side": "remote"})
    assert packets.json()["total"] == ip["packet_count"]
    assert client.get(root + "/flows", params={**drill, "ip": ip["ip"], "ip_side": "remote"}).json()["items"][0]["packet_count"] == 3
    ends = client.post(root + "/ips/query", json={"view": "endpoints"}).json()
    assert sum(row["packet_count"] for row in ends["items"]) == 8 and ends["window_packets"] == 4


def test_partial_retention_reports_ranges_gaps_and_surviving_aggregates(
    client, tmp_path
):
    job, captures = session(client, tmp_path)
    with client.app.state.database.connect() as c:
        c.execute("DELETE FROM packets WHERE capture_id=?", (captures[0],))
        c.execute("DELETE FROM flows WHERE capture_id=?", (captures[0],))
        c.execute(
            "UPDATE captures SET raw_path=NULL,metadata_available=0,packet_index_status='unavailable' WHERE id=?",
            (captures[0],),
        )
        c.execute(
            "INSERT INTO monitor_events(monitor_id,kind,message,started_at,ended_at) VALUES (?,'gap','Network independent capture gap',102,109)",
            (job,),
        )
    root = "/api/v1/analysis/monitors/" + job
    summary = client.get(root).json()
    assert (
        summary["total_packet_count"] == 4
        and not summary["analysis_statistics_available"]
    )
    coverage = summary["coverage"]
    assert (
        coverage["partial_metadata"]
        and coverage["unavailable_count"] == 2
        and len(coverage["gaps"]) == 1
    )
    packets = client.get(root + "/packets").json()
    assert packets["total"] == 2 and packets["coverage"]["partial_metadata"]
    assert (
        sum(p["packet_count"] for p in client.get(root + "/traffic").json()["items"])
        == 4
    )


def test_coarse_retention_never_claims_exact_zero_at_unaligned_boundaries(
    client, tmp_path
):
    job, captures = session(client, tmp_path)
    with client.app.state.database.connect() as c:
        c.execute(
            "DELETE FROM monitor_buckets WHERE monitor_id=? AND interval_seconds=1 AND segment_id IN (SELECT id FROM monitor_segments WHERE capture_id=?)",
            (job, captures[0]),
        )
        c.execute(
            "DELETE FROM monitor_statistics WHERE interval_seconds=1 AND segment_id IN (SELECT id FROM monitor_segments WHERE capture_id=?)",
            (captures[0],),
        )
        c.execute("DELETE FROM packets WHERE capture_id=?", (captures[0],))
        c.execute(
            "UPDATE captures SET metadata_available=0,packet_index_status='unavailable' WHERE id=?",
            (captures[0],),
        )
    root = "/api/v1/analysis/monitors/" + job
    coverage = client.get(
        root + "/coverage?start=1970-01-01T00:01:40Z&end=1970-01-01T00:01:42Z"
    ).json()
    assert coverage["aggregate_resolutions"] == [60, 3600]
    assert not coverage["totals_available"] and coverage["aggregate_boundary_uncertain"]
    assert client.get(root).json()["total_packet_count"] == 4


def test_whole_segment_rollups_and_fixed_window_cache(client, tmp_path, monkeypatch):
    job, captures = session(client, tmp_path)
    db = client.app.state.database
    root = f"/api/v1/analysis/monitors/{job}"
    params = {"start": "1970-01-01T00:01:39Z", "end": "1970-01-01T00:01:52Z"}
    original = db.read
    denied = {"packets"}

    @contextmanager
    def guarded_read(cancelled=None):
        def check(action, table, *_):
            return sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_READ and table in denied else sqlite3.SQLITE_OK

        with original(cancelled) as c:
            c.set_authorizer(check)
            yield c

    monkeypatch.setattr(db, "read", guarded_read)
    denied.add("flows")
    light = client.get(root, params={**params, "light": "true"}).raise_for_status().json()
    assert light["flow_count"] is None and not light["coverage"]["detail_included"]
    denied.remove("flows")
    summary = client.get(root, params=params).raise_for_status().json()
    assert summary["total_packet_count"] == 4 and summary["flow_count"] == 1
    insight = client.get(root + "/insights", params=params).raise_for_status().json()
    assert insight["total_packet_count"] == 4
    denied.add("flows")
    flows = client.get(root + "/flows", params=params).raise_for_status()
    assert flows.json()["items"][0]["packet_count"] == 4 and "cache;desc=" in flows.headers["Server-Timing"]
    with db.connect() as c:
        c.execute(
            "INSERT INTO monitor_segments (id,monitor_id,sequence,source_path,status,closed_at,coverage_start,coverage_end) "
            "VALUES (?,?,3,'later','completed',201,200,201)",
            (str(uuid4()), job),
        )
    later = client.get(root + "/flows", params=params).raise_for_status()
    assert "cache;desc=" in later.headers["Server-Timing"]
    assert later.json()["data_version"] > flows.json()["data_version"]
    light = client.get(root, params={**params, "light": "true"}).raise_for_status().json()
    assert not light["coverage"]["detail_included"] and later.json()["items"] == flows.json()["items"]
    with db.connect() as c:
        c.execute("UPDATE captures SET metadata_available=0,packet_index_status='unavailable' WHERE id=?", (captures[0],))
        c.execute("DELETE FROM packets WHERE capture_id=?", (captures[0],))
        c.execute("DELETE FROM flows WHERE capture_id=?", (captures[0],))
    denied.remove("flows")
    retained = client.get(root + "/flows", params=params).raise_for_status().json()
    assert retained["items"][0]["packet_count"] == 2 and retained["coverage"]["partial_metadata"]


def test_ip_views_and_unclassified_frames_match_packet_reference(client, tmp_path):
    job, ids = session(client, tmp_path)
    root = f"/api/v1/analysis/monitors/{job}"
    db = client.app.state.database
    # Raw Ethernet frames without IP endpoints also contribute to frame totals.
    arp = bytes.fromhex("ffffffffffff001122334455080600010800060400010011223344550a0000010000000000000a000002")
    third = import_file(
        client, write_pcap(tmp_path / "mixed.pcap", [(120, arp, 60), (121, frame(protocol="UDP"), None)]),
        local_ips=("10.0.0.1",),
    )["capture_id"]
    ids.append(third)
    with db.connect() as c:
        c.execute("UPDATE captures SET monitor_id=?,segment_index=3 WHERE id=?", (job, third))
        c.execute(
            "INSERT INTO monitor_segments (id,monitor_id,sequence,capture_id,source_path,status,closed_at) "
            "VALUES (?,?,3,?,?,'parsing',?)", (str(uuid4()), job, third, third, time.time()),
        )
        publish_segment(c, third)
    for start in (None, "1970-01-01T00:01:40.000000001Z"):
        for view in ("remote", "endpoints", "source", "destination"):
            body = IPQuery(start=start, view=view, limit=10)
            with db.read() as c:
                where, args = "capture_id IN (?,?,?)", ids[:]
                if start:
                    where += " AND (time_seconds,time_nanoseconds)>=(100,1)"
                reference = aggregate_ips(c, where, args, ["10.0.0.1"], body)
            response = client.post(root + "/ips/query", json=body.model_dump()).raise_for_status()
            result = response.json()
            for field in ("items", "total", "window_packets", "unassigned_packets"):
                assert result[field] == reference[field], (view, start, field)
            assert all(f"{name};dur=" in response.headers["Server-Timing"] for name in ("segments", "coverage", "aggregate", "count", "sort", "serialize"))
    exact = client.get(root).raise_for_status().json()
    assert exact["total_packet_count"] == 6 and exact["analyzed_packet_count"] == 5
    filtered = client.get(root + "/insights?protocol=arp").raise_for_status().json()
    assert filtered["total_packet_count"] == 1 and filtered["unassigned_packet_count"] == 1
    unfiltered = client.get(root + "/insights").raise_for_status().json()
    assert unfiltered["remote_byte_count"] == sum(host["byte_count"] for host in unfiltered["remote_hosts"])


def test_frame_length_rank_keeps_physical_ties_and_page_bounds(client, tmp_path):
    job, ids = session(client, tmp_path)
    with client.app.state.database.read() as c:
        selected = MonitorScope(client.app.state.database, job, "1970-01-01T00:01:40.000000001Z", None, c)
        window = Window(selected, c)
        expected = c.execute(
            "SELECT capture_id,packet_id FROM packets WHERE capture_id IN (?,?) AND time_seconds>100 "
            "ORDER BY frame_length DESC,capture_id,packet_id LIMIT 2 OFFSET 1", ids,
        ).fetchall()
        assert window.frame_length_keys({ids[0]: 1, ids[1]: 2}, "desc", 2, 1) == expected
