import { computed, ref, shallowReactive, shallowRef, watch, type Ref } from "vue";
import { useDocumentVisibility } from "@vueuse/core";
import {
  fetchHealth, fetchNodes, request, querySignal,
  type HistoryCapture, type NodeInfo, type Page,
} from "@/api";
import { usePolling } from "./usePolling";

export const panelId = "local";
export const statusPrefix = (id: string) => id === panelId ? "" : `/nodes/${encodeURIComponent(id)}`;

interface StorageSummary {
  policy: { raw_quota_bytes: number };
  usage: { accounted_bytes: number; used_bytes: number; database_bytes: number };
  disk: { free_ratio: number; free_bytes: number; safe: boolean };
}

export interface NodeSnapshot {
  history?: Page<HistoryCapture>;
  storage?: StorageSummary;
  historyError?: string;
  storageError?: string;
}

function message(reason: unknown) {
  return reason instanceof Error ? reason.message : "暂时无法读取数据";
}

async function readSnapshot(id: string, detail: boolean, signal: AbortSignal): Promise<NodeSnapshot> {
  const root = statusPrefix(id);
  const options = { signal: querySignal(signal) };
  const [history, storage] = await Promise.allSettled([
    request<Page<HistoryCapture>>(`${root}/captures?limit=${detail ? 5 : 1}&include_monitors=true`, options),
    request<StorageSummary>(root + "/storage", options),
  ]);
  const snapshot: NodeSnapshot = {};
  if (history.status === "fulfilled") snapshot.history = history.value;
  else snapshot.historyError = message(history.reason);
  if (storage.status === "fulfilled") snapshot.storage = storage.value;
  else snapshot.storageError = message(storage.reason);
  return snapshot;
}

export function useNodeStatus(nodeId: Ref<string>) {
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
          node_id: panelId, name: "本地分析节点", base_url: "", reachability: "online",
          checked_at: new Date().toISOString(), health: health.value, error: null,
        });
      } else errors.push("本地面板连接失败，" + message(health.reason));
      if (registry.status === "fulfilled") items.push(...registry.value.items);
      else errors.push("节点列表读取失败，" + message(registry.reason));
      error.value = errors.join("。");
      nodes.value = items;
      const online = new Set(items.filter(node => node.reachability === "online").map(node => node.node_id));
      for (const id of snapshots.keys()) if (!online.has(id)) snapshots.delete(id);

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
  watch([nodeId, visibility], (_, __, onCleanup) => {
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
