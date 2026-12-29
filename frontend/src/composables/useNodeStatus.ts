import { useDocumentVisibility } from "@vueuse/core";
import { computed, ref, shallowReactive, shallowRef, watch, type Ref } from "vue";
import { fetchHistoryPage } from "@/api/captures";
import { querySignal } from "@/api/client";
import { fetchMonitorJobs } from "@/api/monitor";
import { fetchNodes, nodePrefix } from "@/api/nodes";
import { fetchStorage } from "@/api/storage";
import { fetchHealth } from "@/api/system";
import type { HistoryCapture, NodeInfo, Page } from "@/types";
import type { JobListItem } from "@/types/monitor";
import type { StorageStatus } from "@/types/storage";
import { bytes } from "@/utils/format";
import { nodeStates } from "@/utils/labels";
import { usePolling } from "./usePolling";

export const panelId = "local";
export const statusPrefix = (id: string) => id === panelId ? "" : nodePrefix(encodeURIComponent(id));

type StorageSummary = Pick<StorageStatus, "policy" | "usage" | "disk">;
type MonitorSummary = Pick<JobListItem, "status" | "source_label">;

export interface NodeSnapshot {
  monitor?: MonitorSummary;
  monitorError?: string;
  history?: Page<HistoryCapture>;
  storage?: StorageSummary;
  historyError?: string;
  storageError?: string;
}

export function diskStatus(disk: StorageSummary["disk"]) {
  if (!disk.safe) return "空间不足";
  if (disk.resume_safe === false) return "未达恢复线";
  return "水位正常";
}

export function describeNode(node: NodeInfo) {
  const isLocal = node.node_id === panelId;
  const health = node.health;
  const limit = isLocal ? health?.limits?.max_upload_bytes : health?.limits?.capture_max_bytes;
  const address = node.base_url || "—";
  let addressLabel = address;
  if (isLocal) addressLabel = "Panel 本地工作区";
  else if (node.transport === "wss") addressLabel = "WSS 主动隧道";
  else {
    try { addressLabel = new URL(address).host; } catch { /* Display the registered value. */ }
  }
  return {
    id: node.node_id, name: node.name, isLocal, addressLabel,
    transportLabel: isLocal ? "LOCAL" : node.transport === "wss" ? "WSS" :
      address.startsWith("https:") ? "HTTPS" : "HTTP",
    online: node.reachability === "online",
    status: nodeStates[node.reachability] || "未知",
    checkedAt: isLocal ? null : node.checked_at,
    versionLabel: isLocal ? `v${__MONITOR_VERSION__}` : node.agent_version ? `v${node.agent_version}` : "Agent",
    analysisReady: !!health?.analysis_ready,
    captureReady: !!health?.capture_ready,
    tsharkVersion: health?.tshark?.version,
    maxBytesLabel: limit ? bytes(limit) : "—",
    error: node.error || (health && !health.analysis_ready ? health.tshark?.message || "解析引擎未就绪" : null),
  };
}

function message(reason: unknown) {
  return reason instanceof Error ? reason.message : "暂时无法读取数据";
}

async function readSnapshot(id: string, detail: boolean, signal: AbortSignal): Promise<NodeSnapshot> {
  const root = statusPrefix(id);
  const options = { signal: querySignal(signal) };
  const [history, storage, monitors] = await Promise.allSettled([
    fetchHistoryPage(root, { limit: detail ? 5 : 1, include_monitors: "true" }, options),
    fetchStorage(root, options),
    id === panelId ? undefined : fetchMonitorJobs(root, 5, options),
  ]);
  const snapshot: NodeSnapshot = {};
  if (history.status === "fulfilled") snapshot.history = history.value;
  else snapshot.historyError = message(history.reason);
  if (storage.status === "fulfilled") snapshot.storage = storage.value;
  else snapshot.storageError = message(storage.reason);
  if (monitors.status === "fulfilled") {
    snapshot.monitor = monitors.value?.items.find(item => ["running", "paused", "queued", "stopping"].includes(item.status));
  } else snapshot.monitorError = message(monitors.reason);
  return snapshot;
}

export function useNodeStatus(nodeId: Ref<string>, showSnapshot: Ref<boolean>) {
  const nodes = shallowRef<NodeInfo[]>([]);
  const selected = computed(() => nodes.value.find(node => node.node_id === nodeId.value));
  const snapshots = shallowReactive(new Map<string, NodeSnapshot>());
  const visibility = useDocumentVisibility();
  const busy = ref(false);
  const error = ref("");
  let active: AbortController | undefined;

  async function refresh(probe = false) {
    if (active || visibility.value === "hidden") return;
    const current = active = new AbortController();
    const { signal } = current;
    busy.value = true;
    try {
      // The panel probes agents in the background. Only a manual refresh forces a new probe.
      const options = { signal: querySignal(signal) };
      const [health, registry] = await Promise.allSettled([fetchHealth(options), fetchNodes(probe, options)]);
      if (signal.aborted) return;
      const items: NodeInfo[] = [];
      const errors: string[] = [];
      if (health.status === "fulfilled") {
        items.push({
          node_id: panelId, name: "本地观测节点", base_url: "", reachability: "online",
          checked_at: new Date().toISOString(), health: health.value, error: null,
        });
      } else errors.push("本地面板连接失败，" + message(health.reason));
      if (registry.status === "fulfilled") items.push(...registry.value.items);
      else errors.push("节点列表读取失败，" + message(registry.reason));
      error.value = errors.join("。");
      nodes.value = items;
      const online = new Set(items.filter(node => node.reachability === "online").map(node => node.node_id));
      for (const id of snapshots.keys()) if (!online.has(id)) snapshots.delete(id);

      if (!showSnapshot.value) return;
      const detail = !!nodeId.value;
      const queue = [...online].filter(id => !detail || nodeId.value === id);
      // Bound the number of simultaneous requests relayed through the panel.
      async function worker() {
        while (!signal.aborted && queue.length) {
          const id = queue.shift()!;
          const snapshot = await readSnapshot(id, detail, signal);
          if (!signal.aborted) snapshots.set(id, snapshot);
        }
      }
      await Promise.all(Array.from({ length: Math.min(queue.length, 3) }, worker));
    } finally {
      if (active === current) {
        busy.value = false;
        active = undefined;
      }
    }
  }

  const poller = usePolling(refresh, 15000);
  watch([nodeId, visibility, showSnapshot], (_, __, onCleanup) => {
    if (visibility.value === "hidden") return;
    void refresh();
    poller.start();
    onCleanup(() => {
      poller.stop();
      active?.abort();
      active = undefined;
      busy.value = false;
    });
  }, { immediate: true });

  return { nodes, selected, snapshots, error, busy, refresh };
}
