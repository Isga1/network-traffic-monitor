import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import {
  APIError, analysisPath, exportPackets, fetchHistoryPage, fetchMonitorVersion, fetchPacketBytes,
  fetchPackets, monitorAnalysisPath, nodePrefix, packetPath, startCleanup, uploadCapture,
} from "../src/api/index.ts";

function recordRequests(t: TestContext) {
  const calls: { path: string; init: RequestInit }[] = [];
  t.mock.method(globalThis, "fetch", async (path: string, init: RequestInit) => {
    calls.push({ path, init });
    if (path.endsWith("/export")) {
      return new Response("archive", { headers: { "Content-Type": "application/zip" } });
    }
    return Response.json({});
  });
  return calls;
}

test("local history and remote monitor requests keep their respective scopes", async (t) => {
  const calls = recordRequests(t);
  const remote = nodePrefix("agent-a");
  await fetchHistoryPage(nodePrefix(""), { limit: 5, offset: 0, sort: "", include_monitors: "true" });
  await fetchMonitorVersion(remote, "job");
  assert.deepEqual(calls.map((call) => call.path), [
    "/api/v1/captures?limit=5&offset=0&include_monitors=true",
    "/api/v1/nodes/agent-a/monitor/jobs/job?light=true",
  ]);
});

test("a monitor lists and exports packets by window but reads bytes from the source capture", async (t) => {
  const calls = recordRequests(t);
  const prefix = nodePrefix("agent-a");
  const packet = { capture_id: "segment", packet_id: 42 };
  const root = analysisPath(prefix, packet.capture_id, monitorAnalysisPath("job"));
  const { signal } = new AbortController();
  await fetchPackets(root, { ip: "2001:db8::1" }, signal);
  await fetchPacketBytes(packetPath(prefix, packet), true, signal);
  await exportPackets(root, [packet]);
  assert.deepEqual(calls.map((call) => call.path), [
    "/api/v1/nodes/agent-a/analysis/monitors/job/packets?ip=2001%3Adb8%3A%3A1",
    "/api/v1/nodes/agent-a/captures/segment/packets/42/bytes?replay=true",
    "/api/v1/nodes/agent-a/analysis/monitors/job/packets/export",
  ]);
  assert.equal(calls[1]!.init.signal, signal);
  assert.deepEqual(JSON.parse(String(calls[2]!.init.body)), { packets: [packet] });
});

test("offline uploads preserve the request ID, repeated local addresses and analysis options", async (t) => {
  const calls = recordRequests(t);
  await uploadCapture(new File(["abc"], "sample.pcap"), "upload-id", {
    label: "lab", ips: ["10.0.0.1", "2001:db8::1"], networks: ["10.0.0.0/8"], mode: "auto", reclaim: true,
  });
  const { path, init } = calls[0]!;
  assert.equal(path, "/api/v1/imports");
  assert.equal(init.method, "POST");
  assert.ok(init.body instanceof FormData);
  assert.equal(init.body.get("request_id"), "upload-id");
  assert.deepEqual(init.body.getAll("local_ips"), ["10.0.0.1", "2001:db8::1"]);
  assert.equal(init.body.get("local_networks"), "10.0.0.0/8");
  assert.equal(init.body.get("analysis_mode"), "auto");
  assert.equal(init.body.get("reclaim_metadata"), "true");
});

test("cleanup submits the selected preview to the same node and follows cancellation", async (t) => {
  const calls = recordRequests(t);
  const controller = new AbortController();
  await startCleanup(nodePrefix("agent-b"), "request-id", "preview-id", controller.signal);
  const { path, init } = calls[0]!;
  assert.equal(path, "/api/v1/nodes/agent-b/storage/maintenance");
  assert.equal(init.method, "POST");
  assert.deepEqual(JSON.parse(String(init.body)), { request_id: "request-id", preview_id: "preview-id" });
  controller.abort();
  assert.equal(init.signal?.aborted, true);
});

test("HTTP failures keep the backend error code and status", async (t) => {
  t.mock.method(globalThis, "fetch", async () =>
    Response.json({ error: { code: "CAPTURE_BUSY", message: "busy" } }, { status: 409 }),
  );
  await assert.rejects(fetchHistoryPage("", {}), (e) =>
    e instanceof APIError && e.status === 409 && e.code === "CAPTURE_BUSY" && e.message === "busy",
  );
});
