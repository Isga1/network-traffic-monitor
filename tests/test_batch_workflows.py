import io
import json
import struct
import subprocess
import time
from uuid import uuid4
from zipfile import ZipFile

from backend.nodes.link import allowed, decode_response, encode_response
from backend.core.pcap import blocks
from conftest import frame, import_file, write_pcap
from httpx import Response


def test_upload_request_retries_and_quota(client, tmp_path):
    sample = write_pcap(tmp_path / "retry.pcap", [(123, frame(), None)]).read_bytes()
    request_id = str(uuid4())

    def upload(contents=sample):
        return client.post("/api/v1/imports", data={"request_id": request_id}, files={"file": ("retry.pcap", contents)})

    client.app.state.settings.raw_quota_bytes = 1
    assert upload().json()["error"]["code"] == "STORAGE_QUOTA_EXCEEDED"
    assert client.get("/api/v1/imports").json()["total"] == 0
    client.app.state.settings.raw_quota_bytes = 2 * 1024**3
    first = upload()
    assert first.status_code == 202, first.text
    assert upload().json()["import_id"] == first.json()["import_id"]
    assert client.get("/api/v1/imports").json()["total"] == 1
    different = sample[:-1] + bytes([sample[-1] ^ 1])
    assert upload(different).json()["error"]["code"] == "IMPORT_REQUEST_CONFLICT"
    for _ in range(150):
        job = client.get("/api/v1/imports/" + first.json()["import_id"]).json()
        if job["status"] in ("completed", "failed"):
            break
        time.sleep(.02)
    assert job["status"] == "completed", job
    assert client.delete("/api/v1/captures/" + job["capture_id"]).status_code == 200
    assert upload().json()["error"]["code"] == "IMPORT_RESULT_REMOVED"


def test_batch_removal_partial_results_and_read_lease(client, tmp_path):
    path = write_pcap(tmp_path / "batch.pcap", [(123, frame(), None)])
    first, leased, internal = [import_file(client, path)["capture_id"] for _ in range(3)]
    db = client.app.state.database
    monitor, missing = str(uuid4()), str(uuid4())
    with db.connect() as c:
        c.execute("UPDATE captures SET monitor_id=? WHERE id=?", (monitor, internal))

    def removal(mode, ids):
        result = client.post("/api/v1/captures/batch", json={"mode": mode, "capture_ids": ids})
        assert result.status_code == 200, result.text
        return {item["capture_id"]: item for item in result.json()["items"]}

    with db.file_lease(leased):
        partial = removal("raw", [first, leased, internal, missing, first])
    assert len(partial) == 4 and partial[first]["status"] == "completed"
    assert partial[leased]["code"] == "CAPTURE_IN_USE" and partial[leased]["status"] == "failed"
    assert partial[internal]["code"] == "MONITOR_CAPTURE"
    assert partial[missing]["code"] == "CAPTURE_NOT_FOUND"
    first_root = "/api/v1/captures/" + first
    assert client.get(first_root).json()["raw_available"] is False
    assert client.get(first_root + "/flows").json()["total"] == 1
    assert removal("raw", [first])[first]["code"] == "ALREADY_REMOVED"
    assert all(i["status"] == "completed" for i in removal("batch", [first, leased]).values())
    assert all(i["code"] == "ALREADY_REMOVED" for i in removal("batch", [first, leased]).values())
    assert client.get(first_root).status_code == 404


def test_capture_zip_retained_files_and_response_headers(client, baseline, monkeypatch):
    capture = import_file(client, baseline)["capture_id"]
    missing = str(uuid4())

    def export():
        result = client.post("/api/v1/captures/export", json={"capture_ids": [capture, missing]})
        assert result.status_code == 200, result.text
        assert result.headers["content-disposition"] == 'attachment; filename="captures.zip"'
        assert result.headers["cache-control"] == "no-store"
        arc = ZipFile(io.BytesIO(result.content))
        return result, arc, json.loads(arc.read("manifest.json"))["items"]

    result, arc, (found, gone) = export()
    assert arc.read(found["path"]) == baseline.read_bytes()
    assert gone["status"] == "skipped" and gone["code"] == "CAPTURE_NOT_FOUND"
    assert client.post("/api/v1/captures/export", json={"capture_ids": [capture] * 51}).status_code == 422
    archive_response = Response(result.status_code, headers=dict(result.headers), content=result.content)
    _, tunneled = decode_response(encode_response(str(uuid4()), archive_response))
    assert tunneled.content == result.content and tunneled.headers["content-disposition"] == result.headers["content-disposition"]
    assert allowed("POST", "/captures/export") and allowed("POST", "/captures/batch")
    assert not allowed("GET", "/captures/export")
    monkeypatch.setattr("backend.exports.MAX_PAYLOAD_BYTES", 64)
    _, arc, items = export()
    assert arc.namelist() == ["manifest.json"] and items[0]["code"] == "EXPORT_TOO_LARGE"


def test_selected_frames_copy_exact_bytes_nanoseconds_and_l1(client, baseline, tmp_path):
    tcp = frame(flags=4)
    sample = tmp_path / "nanoseconds.pcap"
    sample.write_bytes(struct.pack("<IHHIIIIIIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1, 1000, 123456789, len(tcp), 200) + tcp)
    classic = import_file(client, sample)["capture_id"]
    retained = import_file(client, baseline)["capture_id"]
    storage, db = client.app.state.storage, client.app.state.database
    assert storage.convert(classic, "compress")
    assert storage.convert(retained, "truncate")
    with db.connect() as c:
        full = c.execute("SELECT * FROM storage_assets WHERE capture_id=? AND layer='L0'", (retained,)).fetchone()
    assert storage._delete(full, "test")
    earliest = client.get(f"/api/v1/captures/{retained}/packets?limit=1").json()["items"][0]
    retained_bytes = client.get(f"/api/v1/captures/{retained}/packets/1/bytes").content
    monitor, wrong = str(uuid4()), str(uuid4())
    with db.connect() as c:
        c.execute("INSERT INTO monitor_jobs(id,request_id,parameters,interface,profile,local_ips,source_label,status,created_at) "
                  "VALUES (?,?,'{}','lo','all','[]','','completed',?)", (monitor, str(uuid4()), time.time()))
        c.execute("UPDATE captures SET monitor_id=? WHERE id IN (?,?)", (monitor, classic, retained))

    selection = {"packets": [{"capture_id": identifier, "packet_id": 1} for identifier in (classic, retained, wrong)]}
    wrong_source = client.post(f"/api/v1/captures/{classic}/packets/export", json=selection)
    with ZipFile(io.BytesIO(wrong_source.content)) as arc:
        assert json.loads(arc.read("manifest.json"))["items"][1]["code"] == "PACKET_OUTSIDE_SOURCE"
    response = client.post(f"/api/v1/analysis/monitors/{monitor}/packets/export", json=selection)
    assert response.status_code == 200, response.text
    with ZipFile(io.BytesIO(response.content)) as arc:
        data = arc.read("packets.pcapng")
        classic_item, l1_item, absent = json.loads(arc.read("manifest.json"))["items"]
    assert classic_item["time_nanoseconds"] == 123456789 and classic_item["truncated"]
    assert l1_item["layer"] == "L1" and l1_item["truncated"] and absent["code"] == "PACKET_OUTSIDE_SOURCE"
    payload = []
    for endian, kind, body in blocks(io.BytesIO(data)):
        if kind == 6:
            captured, original = struct.unpack_from(endian + "II", body, 12)
            payload.append((body[20:20 + captured], original))
    assert payload == [(tcp, 200), (retained_bytes, earliest["frame_length"])]
    output = tmp_path / "selected.pcapng"
    output.write_bytes(data)
    readback = subprocess.run(
        [client.app.state.settings.tshark_path, "-r", str(output), "-T", "fields", "-e", "frame.time_epoch", "-e", "frame.len", "-e", "frame.cap_len"],
        capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    assert readback == [f"1000.123456789\t200\t{len(tcp)}", f"{earliest['timestamp_epoch']}\t{earliest['frame_length']}\t{len(retained_bytes)}"]
