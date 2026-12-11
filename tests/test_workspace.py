import json
import time
from uuid import uuid4

from backend.monitor import publish_segment
from conftest import frame, import_file, write_pcap


def session(client, tmp_path):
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
            client, write_pcap(tmp_path / f"{i}.pcap", records), local_ips=("10.0.0.1",)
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


def test_unified_queries_physical_identity_filters_and_no_zero_fill(client, tmp_path):
    job, captures = session(client, tmp_path)
    root = "/api/v1/analysis/monitors/" + job
    summary = client.get(root).json()
    assert summary["total_packet_count"] == 4 and summary["flow_count"] == 1, summary
    assert client.get("/api/v1/captures").json()["total"] == 0
    history = client.get("/api/v1/captures?include_monitors=true").json()
    assert history["total"] == 1 and history["items"][0]["analysis_kind"] == "monitor"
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
