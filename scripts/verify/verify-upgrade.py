"""Round-trip a disposable runner's own UDP packets through the Panel and Agent."""
import hashlib
import http.cookiejar
import json
import socket
import sys
import time
import urllib.request
import uuid
from pathlib import Path

work = Path(sys.argv[1])
client = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                     urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def api(route, body=None):
    req = urllib.request.Request("http://127.0.0.1:8765/api/v1/" + route,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    try:
        response = client.open(req, timeout=30)
    except urllib.error.HTTPError as exc:
        if route.endswith("/bytes"):
            info = json.loads(exc.read(2048))
            raise RuntimeError("Packet bytes query failed", exc.code, info.get("error", {}).get("code"), str(info.get("error", {}).get("message", ""))[:300]) from exc
        raise
    with response:
        if route.endswith("/bytes"):
            return response.read()
        return json.load(response)


api("auth/login", {"password": (work / "password").read_text().strip()})
node, = api("nodes")["items"]
root = "nodes/" + node["node_id"]
record = work / ("candidate.json" if sys.argv[3:] == ["candidate"] else "capture.json")
payload = b"monitor-owned-upgrade-test"
if sys.argv[2] == "rotate":
    jobs = root + "/monitor/jobs"
    job = api(jobs, dict(request_id=str(uuid.uuid4()), interface="lo", profile="compat"))
    route = jobs + "/" + job["job_id"]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        receiver.bind(("127.0.0.1", 38917))
        receiver.settimeout(2)
        time.sleep(2)
        for _ in range(100):
            sender.sendto(payload, receiver.getsockname())
            assert receiver.recv(128) == payload
            time.sleep(.06)
    # Wait for dumpcap to publish the last ring file before stopping.
    for _ in range(40):
        live = api(route)
        if live["processed_packets"] >= 100 or live["status"] != "running":
            break
        time.sleep(.25)
    api(route + "/stop", {})
    for _ in range(60):
        final = api(route)
        if final["status"] == "completed":
            break
        time.sleep(.5)
    print("Rotation counts", {key: final.get(key) for key in
          ("status", "process_starts", "processed_packets", "processed_segments", "lost_segments", "failed_segments", "pause_reason")})
    assert final["status"] == "completed" and final["process_starts"] == 1
    assert final["processed_packets"] == 100 and final["processed_segments"] >= 3
    parts = api(route + "/segments")["items"]
    assert sum(part["packet_count"] for part in parts) == 100
    print("Continuous loopback capture verified", final["processed_segments"], "segments")
    sys.exit(0)
if sys.argv[2] == "capture":
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        receiver.bind(("127.0.0.1", 38917))
        receiver.settimeout(2)
        task = api(root + "/capture/jobs", dict(request_id=str(uuid.uuid4()), interface="lo",
                                                 profile="compat", duration_seconds=5))
        time.sleep(1)
        for _ in range(12):
            sender.sendto(payload, receiver.getsockname())
            assert receiver.recv(128) == payload
            time.sleep(.08)
    for _ in range(60):
        result = api(root + "/capture/jobs/" + task["job_id"])
        if result["status"] == "completed":
            break
        if result["status"] == "failed":
            raise RuntimeError(result.get("error") or result.get("end_reason"))
        time.sleep(.5)
    else:
        raise TimeoutError(f"loopback capture not published ({result['status']})")
    capture = result["capture_id"]
else:
    capture = json.loads(record.read_text())["capture"]
route = root + "/captures/" + capture + "/packets"
page = api(route + "?limit=20")
assert page["total"] == len(page["items"]) == 12
frames = []
for packet in page["items"]:
    raw = api(route + "/" + str(packet["packet_id"]) + "/bytes")
    assert payload in raw
    frames.append(dict(stamp=packet["timestamp"], frame=packet["packet_id"],
                       sha256=hashlib.sha256(raw).hexdigest()))
assert len({item["frame"] for item in frames}) == 12
values = dict(node=node["node_id"], capture=capture, frames=frames)
if sys.argv[2] == "capture":
    record.write_text(json.dumps(values))
else:
    assert json.loads(record.read_text()) == values
print("Verified loopback frames, node, capture, timestamp and raw bytes:", page["total"])
