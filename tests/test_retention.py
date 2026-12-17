from backend.monitor.retention import merge, participation, chart_evidence
from types import SimpleNamespace


def test_retention_intervals_are_independent_of_plot_and_filter_counts():
    def row(a, b, ready, raw):
        return dict(coverage_start=a, coverage_end=b, coverage_source="file_birthtime",
                    metadata_available=True, packet_index_status="ready" if ready else "unavailable",
                    raw_path=raw, raw_layer=raw, grains="60", raw_missing=not raw)
    scope = SimpleNamespace(low=(100, 1), high=(140, 0), requested=["exact-nanosecond", "end"],
                            segments=[row(130, 140, True, None), row(100, 110, True, "L0"),
                                      row(110, 120, False, "L1")])
    result = dict(interval_seconds=1,items=[
        {"bucket_start":"1970-01-01T00:01:41Z","state":"zero"},
        {"bucket_start":"1970-01-01T00:02:01Z","state":"gap"},
        {"bucket_start":"1970-01-01T00:02:02Z","state":"pending"},
    ])
    chart_evidence(scope, result)
    spans = result["retention"]
    assert spans["packets"] == [[100.000000001,110],[130,140]]
    assert spans["flows"] == [[100.000000001,120],[130,140]]
    assert spans["L1"] == [[110,120]] and spans["raw_missing"] == [[130,140]]
    assert spans["gap"] == [[121,122]] and spans["pending"] == [[122,123]]
    assert result["participation"]["ranges"] == [[101,102]]
    actual = participation(scope,"packets",lambda r:r["packet_index_status"]=="ready")
    assert actual["status"] == "partial" and actual["missing_count"] == 1
    scope.segments[0]["coverage_source"] = "unconfirmed"
    assert participation(scope,"packets",lambda r:True)["unknown_count"] == 1
    assert merge([(1, 2),(3, 4),(2, 3)]) == [[1,4]]

def test_packet_expiry_precedes_flow_expiry_and_keeps_leases(client, tmp_path):
    import time
    from test_workspace import session
    from backend.storage.capacity import ledger_bytes, table_bytes
    job, ids = session(client, tmp_path)
    store, db = client.app.state.storage, client.app.state.database
    policy = store.policy().model_dump()
    assert client.put("/api/v1/storage", json={**policy,"flow_days":29}).status_code == 422
    assert client.put("/api/v1/storage", json={**policy,"flow_days":60}).status_code == 200
    if store.maintenance_task:
        store.maintenance_task.result(timeout=10)
    with db.connect() as c:
        c.execute("UPDATE captures SET completed_at=? WHERE monitor_id=?", (time.time()-31*86400,job))
    store._balance("maintenance")
    with db.file_lease(ids[1]):
        store.expire_metadata()
    with db.read() as c:
        assert c.execute("SELECT COUNT(*) FROM packets WHERE capture_id=?", (ids[0],)).fetchone()[0] == 0
        assert c.execute("SELECT COUNT(*) FROM packets WHERE capture_id=?", (ids[1],)).fetchone()[0] == 2
        assert c.execute("SELECT COUNT(*) FROM flows").fetchone()[0] == 2
        assert c.execute("SELECT layer FROM storage_events WHERE reason='metadata_retention'").fetchone()[0] == "L2a"
        if store.dbstat_available:
            assert table_bytes(c) == ledger_bytes(c)
    with db.connect() as c:
        c.execute("UPDATE captures SET completed_at=? WHERE id=?", (time.time()-61*86400,ids[0]))
    store.expire_metadata()
    with db.read() as c:
        assert not c.execute("SELECT 1 FROM flows WHERE capture_id=?", (ids[0],)).fetchone()
        assert c.execute("SELECT 1 FROM flows WHERE capture_id=?", (ids[1],)).fetchone()
        assert not c.execute("PRAGMA foreign_key_check").fetchall()
        assert c.execute("SELECT 1 FROM storage_events WHERE layer='L2b'").fetchone()

def test_aggregate_queries_after_packet_retirement(client, tmp_path):
    from test_workspace import session
    job, ids = session(client, tmp_path)
    root = "/api/v1/analysis/monitors/" + job
    original = client.get(root + "/insights").json()
    flows = client.get(root + "/flows").json()["items"]
    ips = client.post(root + "/ips/query", json={"view":"endpoints"}).json()["items"]
    with client.app.state.database.connect() as c:
        c.execute("DELETE FROM packets")
        c.execute("UPDATE captures SET packet_index_status='unavailable' WHERE monitor_id=?", (job,))
    assert client.get(root + "/packets").json()["total"] == 0
    assert client.get(root + "/flows").json()["items"] == flows
    assert client.post(root + "/ips/query", json={"view":"endpoints"}).json()["items"] == ips
    assert client.post(root + "/ips/query", json={"view":"source"}).status_code == 410
    edge = client.get(root + "/flows?start=1970-01-01T00:01:40.000000001Z").json()
    assert edge["items"][0]["packet_count"] == 2
    assert edge["participation"]["missing_count"] == 1
    with client.app.state.database.connect() as c:
        c.execute("DELETE FROM flows")
        c.execute("UPDATE captures SET metadata_available=0")
    assert client.get(root + "/flows").json()["total"] == 0
    kept = client.get(root + "/insights").json()
    for key in ("total_packet_count", "distribution", "remote_hosts", "remote_ports"):
        assert kept[key] == original[key]
    assert client.get(root + "/insights?port=1").status_code == 410

def test_explicit_replay_is_bounded_cached_and_never_republishes(client,tmp_path,monkeypatch):
    from test_workspace import session
    import backend.packets.replay as replay
    job, ids = session(client,tmp_path)
    db = client.app.state.database
    root = "/api/v1/analysis/monitors/"+job+"/packets"
    params = dict(port=443,protocol="tcp",sort="frame_length",order="desc",limit=2)
    expected = client.get(root, params=params).json()
    with db.connect() as c:
        c.execute("DELETE FROM packets")
        c.execute("UPDATE captures SET packet_index_status='unavailable'")
    assert client.get(root).json()["total"] == 0
    path = "/api/v1/captures/"+ids[0]+"/packets/1"
    assert client.get(path).status_code == 410
    assert client.get(path+"?replay=true").json()["protocol_tree"]
    calls = []
    original = replay.analyze_capture
    def counted(*a,**kw):
        calls.append(True)
        return original(*a,**kw)
    monkeypatch.setattr(replay,"analyze_capture",counted)
    params["replay"] = "true"
    result = client.get(root,params=params)
    assert result.status_code == 200,result.text
    assert result.json()["total"] == 4
    assert result.json()["participation"]["source"] == "replay"
    assert [(p["capture_id"],p["packet_id"]) for p in result.json()["items"]] == [
        (p["capture_id"],p["packet_id"]) for p in expected["items"]]
    assert client.get(root,params={**params,"offset":2}).json()["items"]
    assert client.get(path+"/bytes?replay=true").status_code == 200
    assert len(calls) == 2
    assert not db.raw_readers
    storage = client.app.state.storage
    assert storage.convert(ids[1], "truncate")
    with db.connect() as c:
        assert not c.execute("SELECT 1 FROM packets").fetchall()
        assets = {a["layer"]:a for a in c.execute("SELECT * FROM storage_assets WHERE capture_id=?", (ids[1],))}
    assert storage._delete(assets["L0"], "test")
    assert client.get(root,params=params).json()["participation"]["source"] == "replay_l1"
    assert len(calls) == 4
    l1 = "/api/v1/captures/"+ids[1]+"/packets/1"
    summary = client.get(l1+"?replay=true").json()
    assert summary["replay"] and summary["original_captured_length"] is None
    assert client.get(l1+"/bytes?replay=true").headers["x-packet-source"] == "replay-L1"
    assert storage._delete(assets["L1"], "test")
    assert client.get(root,params=params).status_code == 410
    monkeypatch.setattr(replay,"MAX_FILES",1)
    assert client.get(root,params=params).status_code == 413
    assert not db.raw_readers


def test_alert_evidence_uses_event_intersections_across_pages(client, tmp_path):
    from test_workspace import session
    job, ids = session(client, tmp_path)
    url = "/api/v1/analysis/monitors/" + job + "/alerts"
    assert client.get(url).json()["participation"]["status"] == "unknown"
    with client.app.state.database.connect() as c:
        for start in (100, 102, 109):
            c.execute("""INSERT INTO alerts VALUES (?,?,'test','sample',1,'bytes','all','>',1,2,'low',?,?,0)""",
                      (str(start), ids[0], start, start + 3))
    result = client.get(url, params=dict(start="1970-01-01T00:01:41Z",end="1970-01-01T00:01:51Z",limit=1)).json()
    assert len(result["items"]) == 1 and result["total"] == 3
    assert result["participation"]["ranges"] == [[101,105],[109,111]]
    assert result["participation"]["status"] == "partial"
