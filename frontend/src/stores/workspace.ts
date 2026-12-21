import { defineStore } from "pinia";
import { useRoute, useRouter } from "vue-router";
import type { ViewName } from "../router/names";
import { offlineLevel, offlineReason, type OfflineMode } from "../offline-analysis";
import { localIpReason, unknownDirection } from "../local-addresses";
import {
  computed,
  nextTick,
  reactive,
  ref,
  watch,
} from "vue";
import { checkedPage, nextSort, usePageSize, type Sort } from "../table-query";
import { useAsyncRequest } from "../composables/useAsyncRequest";
import { usePagination } from "../composables/usePagination";
import { fetchHealth, fetchHistoryPage, fetchImportJobs } from "../api/captures";
import { fetchNodes } from "../api/nodes";
import { localInput, trafficGrain, type AxisRange, type TimeRange } from "../analysis-time";
import type { DetectionEvent } from "../detection-ui";
import { batchStates, captureSelectionLimit, exportArchive, type BatchResult } from "../batch-files";
import {
  APIError,
  request,
  query,
  querySignal,
  newRequestId as importRequestId,
  number,
  bytes,
  date,
  directions,
  states,
  type Capture,
  type HistoryCapture,
  type Page,
  type ImportJob,
  type Flow,
  type TrafficPage,
  type Health,
  type Direction,
  type NodeInfo,
} from "../api/index";

export const useWorkspaceStore = defineStore("workspace", () => {
const route = useRoute();

const router = useRouter();

const routeView = ref<ViewName>((route.name as ViewName) || "home");
function resolveRouteTarget(value: ViewName) {
  switch (value) {
    case "nodes":
      return { name: "admin-nodes" };
    case "rules":
      return { name: "admin-rules" };
    case "storage":
      return { name: "admin-storage" };
    case "tasks":
      return { name: "admin-tasks" };
    case "history":
      if (route.name === "node-detail") {
        return { name: "node-detail", params: route.params, query: { tab: "history" } };
      }
      return { name: "admin-history" };
    case "analysis":
      return {
        name: "node-detail",
        params: { id: sourceNodeId.value || "local" },
        query: { tab: "analysis" },
      };
    case "monitor":
      return {
        name: "node-detail",
        params: { id: monitorNodeId.value || sourceNodeId.value || "local" },
        query: { tab: "monitor" },
      };
    default:
      return { name: value };
  }
}
const isAnalysisActive = computed(
  () =>
    routeView.value === "analysis" ||
    (route.name === "node-detail" && route.query.tab === "analysis"),
);
const isHistoryActive = computed(
  () =>
    routeView.value === "history" ||
    routeView.value === "admin-history" ||
    (route.name === "node-detail" && route.query.tab === "history"),
);
const view = computed<ViewName>({
  get: () => routeView.value,
  set: (value) => {
    routeView.value = value;
    const target = resolveRouteTarget(value);
    if (
      route.name !== target.name ||
      ("query" in target && JSON.stringify(route.query) !== JSON.stringify(target.query))
    ) {
      void router.push(target);
    }
  },
});
function navigate(name: ViewName) {
  if (view.value === name) {
    if (name === "history" || name === "admin-history") void run(() => loadHistory());
    else if (name === "tasks" || name === "admin-tasks") void run(() => loadJobs());
    return;
  }
  view.value = name;
}

const analysisTab = ref<"overview" | "packets" | "alerts" | "insights" | "ips" | "events">(
  "overview",
);

const ipOpened = ref(false);

const ipDrill = ref("");

const ipDrillSide = ref<"remote" | "source" | "destination" | "any">("any");

const eventDrill = ref<DetectionEvent | null>(null);

const addressEditor = ref<string | null>(null);

const nodes = ref<NodeInfo[]>([]),
  sourceNodeId = ref("");

const monitorNodeId = ref("");

const captureNodes = computed(() =>
  nodes.value.filter((node) => node.health?.mode === "agent" && node.health.capture_ready),
);

const monitorPrefix = computed(() =>
  monitorNodeId.value ? `/nodes/${monitorNodeId.value}` : "",
);

const recentMonitorNodes = () =>
  (localStorage.getItem("traffic-monitor-node") || "").split(",").filter(Boolean);

function chooseMonitorNode(id: string) {
  monitorNodeId.value = id;
  if (id) {
    const history = [id, ...recentMonitorNodes().filter((nodeId) => nodeId !== id)];
    localStorage.setItem("traffic-monitor-node", history.slice(0, 50).join(","));
  }
}

function restoreMonitorNode() {
  if (captureNodes.value.some((node) => node.node_id === monitorNodeId.value)) return;
  const recent = recentMonitorNodes().find((id) =>
    captureNodes.value.some((node) => node.node_id === id),
  );
  chooseMonitorNode(
    captureNodes.value.find((node) => node.node_id === recent)?.node_id
      ?? captureNodes.value.find((node) => node.node_id === sourceNodeId.value)?.node_id
      ?? captureNodes.value[0]?.node_id
      ?? "",
  );
}

watch(captureNodes, () => {
  if (view.value === "monitor") restoreMonitorNode();
});

function openContinuous() {
  view.value = "monitor";
  restoreMonitorNode();
  void loadNodes().catch(() => {});
}

const sourceName = computed(() =>
  sourceNodeId.value
    ? nodes.value.find((node) => node.node_id === sourceNodeId.value)?.name ||
      "远程节点"
    : "本地面板",
);

const apiPrefix = computed(() =>
  sourceNodeId.value ? `/nodes/${sourceNodeId.value}` : "",
);

const pageTitle = computed(
  () =>
    ({
      home: "节点总览",
      "node-detail": "节点详情",
      "admin-nodes": "节点管理",
      "admin-rules": "告警规则",
      "admin-storage": "存储策略",
      "admin-tasks": "导入任务",
      "admin-history": "历史批次",
      "admin-appearance": "主题与外观",
      analysis: sourceNodeId.value ? "节点流量分析" : "离线流量分析",
      history: "历史批次",
      tasks: "导入任务",
      nodes: "节点管理",
      rules: "告警规则",
      monitor: "持续监控",
      storage: "存储策略",
    })[view.value] || "流量观测台",
);

const pageDescription = computed(
  () =>
    ({
      home: "点击节点卡片查看实时状态、持续监控与深度流量分析。",
      "node-detail": "节点运行环境、持续监控与深度流量分析。",
      "admin-nodes": "连接采集节点，统一管理网络观测。",
      "admin-rules": "用明确的阈值，定位流量变化。",
      "admin-storage": "查看容量、保留目标和磁盘水位。",
      "admin-tasks": "追踪本地文件导入进度，查看解析结果。",
      "admin-history": "回看每次采集，随时继续分析。",
      "admin-appearance": "自定义亮色/暗夜主题与毛玻璃质感。",
      analysis: "从每一个数据包，读懂网络的运行轨迹。",
      history: "回看每次采集，随时继续分析。",
      tasks: "追踪本地文件导入进度，查看解析结果。",
      nodes: "连接采集节点，统一管理网络观测。",
      rules: "用明确的阈值，定位流量变化。",
      monitor: "连续观察节点流量，追踪分段、延迟与采集缺口。",
      storage: "查看容量、保留目标和磁盘水位。",
    })[view.value] || "",
);

const scoped = (path: string, nodeId = sourceNodeId.value) =>
  (nodeId ? `/nodes/${nodeId}` : "") + path;

let historyVersion = 0,
  sourceGeneration = 0,
  nodeRegistryVersion = 0;

async function loadNodes(refresh = true) {
  const version = ++nodeRegistryVersion;
  const data = await fetchNodes(refresh);
  if (version === nodeRegistryVersion) nodes.value = data.items;
}

function updateNodes(items: NodeInfo[]) {
  nodeRegistryVersion++;
  nodes.value = items;
  if (
    sourceNodeId.value &&
    !items.some((node) => node.node_id === sourceNodeId.value)
  )
    void switchSource("");
}

async function switchSource(nodeId: string) {
  cancelAnalysis();
  const previousView = view.value;
  const generation = ++sourceGeneration,
    summary = ++summaryVersion;
  flowVersion++;
  trafficVersion++;
  historyVersion++;
  sourceNodeId.value = nodeId;
  historySort.value = null;
  selectedId.value = "";
  capture.value = null;
  traffic.value = null;
  recentCaptures.value = [];
  history.value = { items: [], total: 0, limit: 10, offset: 0 };
  loading.value = true;
  captureLoading.value = false;
  error.value = "";
  if (["home", "rules", "nodes", "monitor", "storage", "admin-nodes", "admin-rules", "admin-storage", "admin-appearance"].includes(previousView) || (previousView === "node-detail" && !isAnalysisActive.value && !isHistoryActive.value)) {
    loading.value = false;
    return;
  }
  try {
    await loadHistory(0);
    if (
      generation !== sourceGeneration ||
      sourceNodeId.value !== nodeId ||
      summary !== summaryVersion ||
      view.value !== previousView
    )
      return;
    if (isHistoryActive.value) return;
    if (history.value.items[0])
      await selectCapture(history.value.items[0].capture_id, nodeId);
  } catch (reason) {
    if (generation === sourceGeneration && sourceNodeId.value === nodeId)
      error.value = message(reason);
  } finally {
    if (generation === sourceGeneration && sourceNodeId.value === nodeId) {
      loading.value = false;
    }
  }
}

async function openAnalysis() {
  view.value = "analysis";
  if (!capture.value && !loading.value) await switchSource(sourceNodeId.value);
}

async function openRemoteCapture(captureId: string, nodeId: string) {
  if (sourceNodeId.value !== nodeId) {
    recentCaptures.value = [];
    history.value = { items: [], total: 0, limit: 10, offset: 0 };
  }
  await selectCapture(captureId, nodeId);
  await run(() => loadHistory(0));
}

const packetFlowId = ref<number | null>(null);

function openIps() {
  ipOpened.value = true;
  analysisTab.value = "ips";
  ipDrill.value = "";
  eventDrill.value = null;
}

function drillIp(ip: string, target: "overview" | "packets", side: typeof ipDrillSide.value) {
  eventDrill.value = null;
  ipDrill.value = ip;
  ipDrillSide.value = side;
  packetFlowId.value = null;
  analysisTab.value = target;
  if (target === "overview") {
    Object.assign(filters, { ip, port: "", protocol: "", direction: "" });
    void applyFilters();
  }
}

function showEvidence(event: DetectionEvent) {
  eventDrill.value = event;
  ipDrill.value = event.source_ip;
  ipDrillSide.value = "any";
  const { start, end } = event.evidence;
  Object.assign(range, { start: localInput(start), end: localInput(end) });
  void commitSelection({ start, end });
  showPackets();
}

function returnEvents() {
  eventDrill.value = null;
  ipDrill.value = "";
  analysisTab.value = "events";
}

function addressSaved() {
  scopeTick.value++;
  if (analysisTab.value === "overview") void run(() => loadFlows(flows.value.offset, true));
}

function showPackets(flowId: number | null = null) {
  packetFlowId.value = flowId;
  analysisTab.value = "packets";
}

const recentCaptures = ref<HistoryCapture[]>([]);

const removalTarget = ref<{
  captures: HistoryCapture[];
  nodeId: string;
  source: string;
  mode: "raw" | "batch";
  batch: boolean;
} | null>(null);

const removalNotice = ref("");

const historySelection = ref(new Map<string, HistoryCapture>());

const historyReport = ref<BatchResult[]>([]);

const historySelectionError = ref("");

const historyExportBusy = ref(false);

let historySelectionVersion = 0;

watch(sourceNodeId, () => {
  historySelectionVersion++;
  historySelection.value.clear();
  historyReport.value = [];
  historySelectionError.value = "";
  historyExportBusy.value = false;
  removalNotice.value = "";
  removalTarget.value = null;
}, { flush: "sync" });

function openRemoval(items: HistoryCapture[], mode: "raw" | "batch", batch = false) {
  if (!items.length) return;
  removalTarget.value = {
    captures: items,
    nodeId: sourceNodeId.value,
    source: sourceName.value,
    mode,
    batch,
  };
}

async function afterRemoval(mode: "raw" | "batch", results?: BatchResult[]) {
  const target = removalTarget.value;
  removalTarget.value = null;
  if (!target || target.nodeId !== sourceNodeId.value) return;
  const captures = new Map(target.captures.map((capture) => [capture.capture_id, capture]));
  const completed = results?.filter((item) => item.status === "completed").map((item) => item.capture_id)
    ?? [...captures.keys()];
  if (results) {
    removalNotice.value = "";
    historyReport.value = results.map((item) => ({ ...item, filename: captures.get(item.capture_id)?.filename }));
    for (const item of results) if (item.status !== "failed") historySelection.value.delete(item.capture_id);
  } else {
    historyReport.value = [];
    for (const id of completed) historySelection.value.delete(id);
    removalNotice.value = `${target.source} · ${target.captures[0]?.filename} ${mode === "raw" ? "原包和包索引已清理，汇总与告警已保留" : "批次及其告警已删除"}`;
  }
  if (completed.includes(selectedId.value)) {
    summaryVersion++;
    capture.value = null;
    selectedId.value = "";
  }
  await run(async () => {
    await loadHistory();
    if (!history.value.offset && !historySort.value) return;
    const latest = await request<Page<HistoryCapture>>(scoped("/captures?limit=4&include_monitors=true", target.nodeId));
    if (target.nodeId === sourceNodeId.value) recentCaptures.value = latest.items;
  });
}

const health = ref<Health | null>(null);

const connectionError = ref(""),
  error = ref("");

const history = ref<Page<HistoryCapture>>({
  items: [],
  total: 0,
  limit: 10,
  offset: 0,
});

const selectableHistory = computed(() => history.value.items.filter((item) => item.analysis_kind !== "monitor"));

const historyPageSelected = computed(() => selectableHistory.value.filter((item) => historySelection.value.has(item.capture_id)).length);

const fullHistoryPage = computed(() => !!selectableHistory.value.length && historyPageSelected.value === selectableHistory.value.length);

function selectHistory(items: HistoryCapture[], checked: boolean) {
  historySelectionError.value = "";
  if (checked && new Set([...historySelection.value.keys(), ...items.map((item) => item.capture_id)]).size > captureSelectionLimit) {
    historySelectionError.value = `最多选择 ${captureSelectionLimit} 个批次。可减少每页行数或取消部分选择。`;
    return false;
  }
  for (const item of items) {
    if (checked) historySelection.value.set(item.capture_id, item);
    else historySelection.value.delete(item.capture_id);
  }
  return true;
}

function checkHistory(event: Event, items: HistoryCapture[]) {
  const input = event.target as HTMLInputElement;
  if (!selectHistory(items, input.checked)) input.checked = false;
}

async function exportHistory() {
  if (!historySelection.value.size || historyExportBusy.value) return;
  const version = historySelectionVersion;
  const labels = new Map(historySelection.value);
  historyExportBusy.value = true;
  historySelectionError.value = "";
  historyReport.value = [];
  removalNotice.value = "";
  try {
    const items = await exportArchive(scoped("/captures/export"), { capture_ids: [...labels.keys()] }, "captures.zip");
    if (version === historySelectionVersion)
      historyReport.value = items.map((item) => ({ ...item, filename: item.filename || labels.get(item.capture_id)?.filename }));
  } catch (reason) {
    if (version === historySelectionVersion) historySelectionError.value = message(reason);
  } finally {
    if (version === historySelectionVersion) historyExportBusy.value = false;
  }
}

const jobs = ref<Page<ImportJob>>({
  items: [],
  total: 0,
  limit: 10,
  offset: 0,
});

const capture = ref<Capture | null>(null),
  selectedId = ref("");

const monitorStates: Record<string, string> = {
  running: "实时更新",
  paused: "已暂停",
  completed: "已停止",
  interrupted: "重启中断",
  queued: "等待启动",
  stopping: "正在结束",
};

const analysisKind = ref<"capture" | "monitor">("capture"),
  scopeTick = ref(0),
  rangeRevision = ref(0),
  windowPreset = ref("300"),
  autoRefresh = ref(true);

const analysisRoot = (id = selectedId.value) =>
  analysisKind.value === "monitor"
    ? `/analysis/monitors/${id}`
    : `/captures/${id}`;

const monitorQueryBase = computed(() =>
  analysisKind.value === "monitor" ? analysisRoot() : undefined,
);

const analysisRange = computed(() => ({ ...appliedRange }));

const scopeRefreshState = ref<"idle" | "manual" | "automatic">("idle");

const scopeError = ref("");

const fixedHistory = computed(() =>
  windowPreset.value === "custom",
);

const chartRange = ref<TimeRange | null>(null);

const brushing = ref(false);

const chartSelection = computed<AxisRange | null>(() => appliedRange.start && appliedRange.end
  ? { start: Date.parse(appliedRange.start), end: Date.parse(appliedRange.end) }
  : null);

function updateWindow() {
  if (analysisKind.value === "monitor" && windowPreset.value !== "custom") {
    const end = Math.floor(Date.now() / 1000) * 1000;
    Object.assign(appliedRange, {
      start: new Date(end - Number(windowPreset.value) * 1000).toISOString(),
      end: new Date(end).toISOString(),
    });
  }
}

let scopeRequest = 0;

let scopeDataVersion: number | undefined;

let scopeController: AbortController | undefined;

let flowController: AbortController | undefined;

let trafficController: AbortController | undefined;

function cancelAnalysis() {
  scopeController?.abort();
  flowController?.abort();
  trafficController?.abort();
}

function monitorSummary(id = selectedId.value) {
  return analysisRoot(id) + query({ ...timeParams(), light: "true" });
}

async function refreshScope(reason: "manual" | "automatic" | "window" | "selection" = "manual") {
  const automatic = reason === "automatic";
  const resetPage = reason === "window" || reason === "selection";
  if (analysisKind.value !== "monitor" || !selectedId.value || captureLoading.value) return;
  if (automatic && (scopeRefreshState.value !== "idle" || fixedHistory.value || brushing.value ||
    flowLoading.value || trafficLoading.value)) return;
  scopeController?.abort();
  scopeController = new AbortController();
  const { signal } = scopeController;
  const generation = ++scopeRequest;
  scopeRefreshState.value = automatic ? "automatic" : "manual";
  const id = selectedId.value,
    node = sourceNodeId.value;
  const current = () => !signal.aborted && generation === scopeRequest && id === selectedId.value &&
    node === sourceNodeId.value && isAnalysisActive.value;
  try {
    if (automatic && capture.value?.data_version !== undefined) {
      const version = await request<{ data_version: number; status: string }>(
        scoped(`/monitor/jobs/${id}?light=true`, node),
        { signal: querySignal(signal) },
      );
      if (!current()) return;
      if (version.data_version === scopeDataVersion) {
        scopeError.value = "";
        return;
      }
    }
    updateWindow();
    if (resetPage) rangeRevision.value++;
    else scopeTick.value++;
    const work = [request<Capture>(scoped(monitorSummary(id), node), { signal: querySignal(signal) }).then((result) => {
      if (current()) {
        capture.value = result;
        scopeDataVersion = result.data_version;
      }
    })];
    if (analysisTab.value === "overview") work.push(loadFlows(resetPage ? 0 : flows.value.offset, automatic));
    if (reason !== "selection")
      work.push(loadTraffic(resetPage ? 0 : traffic.value?.offset || 0, automatic));
    const results = await Promise.allSettled(work);
    const failure = results.find((result) => result.status === "rejected");
    if (current()) scopeError.value = failure?.status === "rejected" ? message(failure.reason) : "";
  } catch (reason) {
    if (current()) scopeError.value = message(reason);
  } finally {
    if (generation === scopeRequest) scopeRefreshState.value = "idle";
  }
}

async function openMonitor(id: string) {
  await selectCapture(id, monitorNodeId.value, "monitor");
}

const loading = ref(true),
  captureLoading = ref(false),
  flowLoading = ref(false),
  trafficLoading = ref(false);

const flows = ref<Page<Flow>>({ items: [], total: 0, limit: 10, offset: 0 });

const { size: flowSize } = usePagination("flows", 10);

const { size: historySize } = usePagination("history", 10);

const flowSort = ref<Sort | null>(null);

const historySort = ref<Sort | null>(null);

const traffic = ref<TrafficPage | null>(null);

const unfilteredFlowCount = ref<{ key: string; total: number }>();

const filters = reactive({ ip: "", port: "", protocol: "", direction: "" });

const appliedFilters = reactive({
  ip: "",
  port: "",
  protocol: "",
  direction: "",
});

const range = reactive({ start: "", end: "" }),
  appliedRange = reactive({ start: "", end: "" });

const trafficDirection = ref(""),
  metric = ref<"bytes" | "packets">("bytes");

const showUpload = ref(false),
  uploadBusy = ref(false),
  uploadError = ref("");

interface UploadEntry {
  file: File;
  requestId: string;
  validation: string;
  error: string;
  uploading: boolean;
  job: ImportJob | null;
}

const uploadEntries = ref<UploadEntry[]>([]);

const uploadOptions = ref<{
  label: string; ips: string[]; networks: string[]; mode: OfflineMode; reclaim: boolean;
} | null>(null);

const uploadReady = computed(() => uploadEntries.value.filter((entry) => !entry.validation && !entry.error && !entry.job));

const fileInput = ref<HTMLInputElement | null>(null);

const sourceLabel = ref(""),
  localIps = ref(""),
  offlineMode = ref<OfflineMode>("auto"),
  reclaimMetadata = ref(false),
  dragging = ref(false);

const currentJob = ref<ImportJob | null>(null),
  modal = ref<HTMLElement | null>(null);

let previousFocus: HTMLElement | null = null;

let polling = false,
  disposed = false;

let summaryVersion = 0,
  flowVersion = 0,
  trafficVersion = 0;

const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;

const pending = computed(
  () =>
    currentJob.value &&
    ["queued", "analyzing"].includes(currentJob.value.status),
);

const activeFilters = computed(
  () => Object.values(appliedFilters).filter(Boolean).length,
);

const duration = computed(() =>
  capture.value?.start_time && capture.value.end_time
    ? Math.max(
        0,
        (Date.parse(capture.value.end_time) -
          Date.parse(capture.value.start_time)) /
          1000,
      ).toFixed(2)
    : "0.00",
);

const peak = computed(
  () =>
    traffic.value?.items.reduce(
      (max, item) => Math.max(max, item.byte_count ?? 0),
      0,
    ) || 0,
);

const visiblePackets = computed(
  () =>
    traffic.value?.items.reduce(
      (sum, item) => sum + (item.packet_count ?? 0),
      0,
    ) || 0,
);

const message = (value: unknown) =>
  value instanceof Error ? value.message : "请求失败，请稍后重试";

async function loadHistory(offset = history.value.offset) {
  const version = ++historyVersion,
    nodeId = sourceNodeId.value;
  const sort = historySort.value;
  const data = await checkedPage((pageOffset) => fetchHistoryPage(
    scoped(`/captures${query({ limit: historySize.value, offset: pageOffset, include_monitors: "true", ...sort })}`, nodeId),
  ), offset, sort);
  if (version !== historyVersion || nodeId !== sourceNodeId.value) return;
  history.value = data;
  if (offset === 0 && !sort) recentCaptures.value = history.value.items.slice(0, 4);
}

async function loadJobs(offset = jobs.value.offset) {
  jobs.value = await fetchImportJobs(offset);
}

const actionRunner = useAsyncRequest();

async function run(action: () => Promise<unknown>) {
  error.value = "";
  await actionRunner.run(action);
  if (actionRunner.error.value) error.value = actionRunner.error.value;
}

function timeParams() {
  return { start: appliedRange.start, end: appliedRange.end };
}

function rangeKey() {
  return JSON.stringify([sourceNodeId.value, selectedId.value, appliedRange.start, appliedRange.end]);
}

const shownFlowCount = computed(() =>
  capture.value?.flow_count ?? (unfilteredFlowCount.value?.key === rangeKey() ? unfilteredFlowCount.value.total : null),
);

let loadedFlowRange = "";

let loadedFlowTick = -1;

async function loadFlows(offset = 0, automatic = false) {
  const id = selectedId.value,
    version = ++flowVersion;
  const nodeId = sourceNodeId.value;
  if (!id) return;
  flowController?.abort();
  flowController = new AbortController();
  const { signal } = flowController;
  const key = rangeKey();
  const tick = scopeTick.value;
  const filter = { ...appliedFilters };
  if (!automatic) flowLoading.value = true;
  try {
    const sort = flowSort.value;
    const time = timeParams();
    const side = appliedFilters.ip === ipDrill.value ? ipDrillSide.value : "any";
    const windowed = analysisKind.value === "capture" && !!(time.start || time.end || side !== "any");
    const data = await checkedPage((pageOffset) => request<Page<Flow>>(
      scoped(
        `${analysisRoot(id)}/flows${query({ ...filter, ...time, ip_side: side === "any" ? "" : side, windowed: windowed ? "true" : "", limit: flowSize.value, offset: pageOffset, ...sort })}`,
        nodeId,
      ),
      { signal: querySignal(signal) },
    ), offset, sort);
    if (
      id === selectedId.value &&
      nodeId === sourceNodeId.value &&
      version === flowVersion &&
      !signal.aborted
    ) {
      if (windowed && data.count_scope !== "window") {
        flows.value = { items: [], total: 0, limit: flowSize.value, offset: 0 };
        throw new Error("节点版本未提供选区会话计数，请更新 Agent。");
      }
      flows.value = data;
      loadedFlowRange = key;
      loadedFlowTick = tick;
      if (analysisKind.value === "monitor" && !Object.values(filter).some(Boolean))
        unfilteredFlowCount.value = { key, total: data.total };
    }
  } catch (reason) {
    if (!signal.aborted) throw reason;
  } finally {
    if (version === flowVersion) flowLoading.value = false;
  }
}

const trafficGrainOverride = ref<number | null>(null);

const trafficInterval = computed(() => traffic.value?.interval_seconds || 1);

async function loadTraffic(offset = 0, automatic = false) {
  const id = selectedId.value,
    version = ++trafficVersion;
  const nodeId = sourceNodeId.value;
  if (!id) return;
  trafficController?.abort();
  trafficController = new AbortController();
  const { signal } = trafficController;
  const time = chartRange.value || (analysisKind.value === "monitor" ? timeParams() : undefined);
  const resolutions = capture.value?.traffic_resolutions;
  if (analysisKind.value !== "monitor" && resolutions?.length === 0) return;
  const requestedGrain = trafficGrainOverride.value ?? (time ? trafficGrain(time) : resolutions?.[0] || 1);
  const grain = analysisKind.value !== "monitor" && resolutions?.length
    ? resolutions.find((resolution) => resolution >= requestedGrain) ?? resolutions.at(-1) ?? requestedGrain
    : requestedGrain;
  if (traffic.value?.interval_seconds !== grain) offset = 0;
  if (!automatic) trafficLoading.value = true;
  try {
    const data = await request<TrafficPage>(
      scoped(
        `${analysisRoot(id)}/traffic${query({ ...time, direction: trafficDirection.value, limit: 3600, offset, interval_seconds: grain })}`,
        nodeId,
      ),
      { signal: querySignal(signal) },
    );
    if (
      id === selectedId.value &&
      nodeId === sourceNodeId.value &&
      version === trafficVersion &&
      !signal.aborted
    )
      traffic.value = { ...data, interval_seconds: data.interval_seconds ?? grain };
  } catch (reason) {
    if (!signal.aborted) throw reason;
  } finally {
    if (version === trafficVersion) trafficLoading.value = false;
  }
}

watch([view, analysisTab], ([section, tab]) => {
  if (section !== "analysis") {
    cancelAnalysis();
    return;
  }
  if (tab !== "overview") {
    flowController?.abort();
    return;
  }
  if (capture.value && !captureLoading.value && !flowLoading.value &&
      (loadedFlowRange !== rangeKey() || loadedFlowTick !== scopeTick.value) &&
      (analysisKind.value === "monitor" || capture.value.metadata_available !== false))
    void run(() => loadFlows(flows.value.offset, true));
});

async function selectCapture(
  id: string,
  nodeId = sourceNodeId.value,
  kind?: "capture" | "monitor",
) {
  const version = ++summaryVersion;
  cancelAnalysis();
  scopeRequest++;
  scopeRefreshState.value = "idle";
  scopeController = new AbortController();
  const { signal } = scopeController;
  scopeDataVersion = undefined;
  scopeError.value = "";
  loading.value = false;
  sourceNodeId.value = nodeId;
  selectedId.value = id;
  analysisKind.value =
    kind ||
    history.value.items.find((item) => item.capture_id === id)?.analysis_kind ||
    "capture";
  analysisTab.value = "overview";
  ipOpened.value = false;
  ipDrill.value = "";
  ipDrillSide.value = "any";
  eventDrill.value = null;
  addressEditor.value = null;
  packetFlowId.value = null;
  view.value = "analysis";
  capture.value = null;
  traffic.value = null;
  chartRange.value = null;
  loadedFlowRange = "";
  unfilteredFlowCount.value = undefined;
  trafficGrainOverride.value = null;
  brushing.value = false;
  flowSort.value = null;
  flows.value = { items: [], total: 0, limit: 10, offset: 0 };
  Object.assign(filters, { ip: "", port: "", protocol: "", direction: "" });
  Object.assign(appliedFilters, filters);
  Object.assign(range, { start: "", end: "" });
  Object.assign(appliedRange, range);
  if (analysisKind.value === "monitor") {
    windowPreset.value = "300";
    updateWindow();
  }
  trafficDirection.value = "";
  captureLoading.value = true;
  await run(async () => {
    const monitor = analysisKind.value === "monitor";
    const windowQueries = monitor ? Promise.allSettled([loadFlows(), loadTraffic()]) : null;
    try {
      const data = await request<Capture>(
        scoped(monitor ? monitorSummary(id) : analysisRoot(id), nodeId),
        { signal: querySignal(signal) },
      );
      if (signal.aborted || version !== summaryVersion) return;
      capture.value = data;
      captureLoading.value = false;
      if (monitor) {
        scopeDataVersion = data.data_version;
        const failure = (await windowQueries)?.find((result) => result.status === "rejected");
        if (failure?.status === "rejected") throw failure.reason;
      } else {
        await Promise.all([
          data.metadata_available === false ? Promise.resolve() : loadFlows(),
          data.traffic_resolutions?.length === 0 ? Promise.resolve() : loadTraffic(),
        ]);
      }
    } catch (reason) {
      if (!signal.aborted && version === summaryVersion) throw reason;
    } finally {
      if (version === summaryVersion) captureLoading.value = false;
    }
  });
}

async function applyFilters() {
  if (
    filters.port &&
    (!/^\d+$/.test(filters.port) || Number(filters.port) > 65535)
  ) {
    error.value = "端口请输入 0–65535 之间的整数";
    return;
  }
  Object.assign(appliedFilters, filters, { ip: filters.ip.trim() });
  await run(() => loadFlows());
}

async function resetFilters() {
  Object.assign(filters, { ip: "", port: "", protocol: "", direction: "" });
  await applyFilters();
}

async function applyRange(reset = false) {
  if (reset && analysisKind.value === "monitor") {
    await resumeLive();
    return;
  }
  if (reset) {
    Object.assign(range, { start: "", end: "" });
    chartRange.value = null;
  }
  if (range.start && range.end && Date.parse(range.start) >= Date.parse(range.end)) {
    error.value = "开始时间必须早于结束时间";
    return;
  }
  await commitSelection({
    start: range.start ? new Date(range.start).toISOString() : "",
    end: range.end ? new Date(range.end).toISOString() : "",
  });
}

async function commitSelection(selection: TimeRange) {
  if (selection.start === appliedRange.start && selection.end === appliedRange.end) return;
  if (analysisKind.value === "monitor") {
    pinViewport();
    windowPreset.value = "custom";
  }
  Object.assign(appliedRange, selection);
  if (analysisKind.value !== "monitor") rangeRevision.value++;
  await run(() =>
    analysisKind.value === "monitor"
      ? refreshScope("selection")
      : analysisTab.value === "overview" ? loadFlows() : Promise.resolve(),
  );
}

function selectTimeline(selection: AxisRange) {
  const selected = { start: new Date(selection.start).toISOString(), end: new Date(selection.end).toISOString() };
  Object.assign(range, { start: localInput(selected.start), end: localInput(selected.end) });
  void commitSelection(selected);
}

function pinViewport() {
  chartRange.value ||= { ...appliedRange };
}

function interactTimeline(active: boolean) {
  brushing.value = active;
  if (active && scopeRefreshState.value === "automatic") {
    cancelAnalysis();
    scopeRequest++;
    scopeRefreshState.value = "idle";
  }
}

async function changePreset() {
  if (fixedHistory.value) {
    pinViewport();
    Object.assign(range, { start: localInput(appliedRange.start), end: localInput(appliedRange.end) });
    return;
  }
  chartRange.value = null;
  await refreshScope("window");
}

async function resumeLive() {
  windowPreset.value = "300";
  autoRefresh.value = true;
  await changePreset();
}

async function sortFlows(key?: string) {
  const previous = flowSort.value;
  flowSort.value = key ? nextSort(previous, key) : null;
  try {
    await loadFlows();
  } catch (reason) {
    flowSort.value = previous;
    error.value = message(reason);
  }
}

async function sortHistory(key?: string) {
  const previous = historySort.value;
  historySort.value = key ? nextSort(previous, key) : null;
  try {
    await loadHistory(0);
  } catch (reason) {
    historySort.value = previous;
    error.value = message(reason);
  }
}

function chooseFiles(chosen: FileList | undefined | null) {
  if (!chosen?.length || uploadBusy.value) return;
  if (chosen.length > 20) {
    uploadError.value = "每次最多选择 20 个文件，请减少选择后重试。";
    return;
  }
  uploadError.value = "";
  uploadOptions.value = null;
  const limit = health.value?.limits.max_upload_bytes;
  uploadEntries.value = Array.from(chosen, (file) => ({
    file,
    requestId: importRequestId(),
    validation: !/\.pcap(ng)?$/i.test(file.name) ? "请选择 PCAP 或 PCAPNG 文件"
      : limit != null && file.size > limit ? `单文件不能超过 ${bytes(limit)}` : "",
    error: "",
    uploading: false,
    job: null,
  }));
}

function fileChange(event: Event) {
  const input = event.target as HTMLInputElement;
  chooseFiles(input.files);
  input.value = "";
}

function dropFile(event: DragEvent) {
  dragging.value = false;
  chooseFiles(event.dataTransfer?.files);
}

async function openUpload() {
  previousFocus = document.activeElement as HTMLElement;
  showUpload.value = true;
  uploadError.value = "";
  await nextTick();
  modal.value?.focus();
}

function closeUpload() {
  if (uploadBusy.value) return;
  showUpload.value = false;
  previousFocus?.focus();
}

function trapFocus(event: KeyboardEvent) {
  if (event.key === "Escape") closeUpload();
  if (event.key !== "Tab") return;
  const nodes = modal.value?.querySelectorAll<HTMLElement>(
    'button:not(:disabled), input:not(:disabled), [tabindex="0"]',
  );
  if (!nodes?.length) return;
  const first = nodes[0]!,
    last = nodes[nodes.length - 1]!;
  if (
    event.shiftKey &&
    (document.activeElement === first || document.activeElement === modal.value)
  ) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

async function upload(entries = uploadReady.value) {
  if (!entries.length || uploadBusy.value) return;
  uploadBusy.value = true;
  uploadError.value = "";
  const addresses = localIps.value.split(/[,，\s]+/).filter(Boolean);
  const options = uploadOptions.value ??= {
    label: sourceLabel.value,
    ips: addresses.filter((address) => !address.includes("/")),
    networks: addresses.filter((address) => address.includes("/")),
    mode: offlineMode.value,
    reclaim: offlineMode.value !== "summary" && reclaimMetadata.value,
  };
  let invalidIpCount = 0;
  try {
    for (const entry of entries) {
      entry.uploading = true;
      entry.error = "";
      const data = new FormData();
      data.append("file", entry.file);
      data.append("request_id", entry.requestId);
      data.append("source_label", options.label);
      options.ips.forEach((ip) => data.append("local_ips", ip));
      options.networks.forEach((network) => data.append("local_networks", network));
      data.append("analysis_mode", options.mode);
      data.append("reclaim_metadata", String(options.reclaim));
      try {
        entry.job = await request<ImportJob>("/imports", {
          method: "POST", body: data, signal: AbortSignal.timeout(180000),
        });
      } catch (reason) {
        if (reason instanceof APIError && reason.code === "INVALID_IP") invalidIpCount++;
        entry.error = message(reason);
      } finally {
        entry.uploading = false;
      }
    }
    if (invalidIpCount === entries.length && uploadEntries.value.every((entry) => !entry.job)) uploadOptions.value = null;
    const single = uploadEntries.value.length === 1 ? uploadEntries.value[0]?.job : null;
    if (single && single.status !== "failed") {
      currentJob.value = single;
      uploadBusy.value = false;
      closeUpload();
      uploadEntries.value = [];
      uploadOptions.value = null;
      if (single.status === "completed" && single.capture_id) await selectCapture(single.capture_id, "");
    }
    if (entries.some((entry) => entry.job)) await Promise.all([loadJobs(0), loadHistory()]);
  } catch (reason) {
    uploadError.value = message(reason);
  } finally {
    uploadBusy.value = false;
  }
}

function retryUpload(entry: UploadEntry) {
  if (entry.job?.status === "failed") {
    entry.requestId = importRequestId();
    entry.job = null;
  }
  void upload([entry]);
}

async function openImport(entry: UploadEntry) {
  if (!entry.job?.capture_id || entry.job.status !== "completed") return;
  closeUpload();
  await selectCapture(entry.job.capture_id, "");
}

async function refresh() {
  loading.value = true;
  await run(async () => {
    health.value = await fetchHealth();
    connectionError.value = "";
    await Promise.all([loadHistory(), loadJobs()]);
    if (
      !selectedId.value &&
      history.value.items[0] &&
      isAnalysisActive.value
    )
      await selectCapture(history.value.items[0].capture_id);
  });
  loading.value = false;
}

async function pollJobs() {
  if (polling || disposed) return;
  polling = true;
  try {
    if (
      currentJob.value &&
      ["queued", "analyzing"].includes(currentJob.value.status)
    ) {
      const id = currentJob.value.import_id;
      const job = await request<ImportJob>(`/imports/${id}`);
      if (disposed) return;
      if (currentJob.value?.import_id === id) {
        currentJob.value = job;
        if (job.status === "completed" && job.capture_id) {
          if (!showUpload.value) await selectCapture(job.capture_id, "");
          await Promise.all([loadHistory(0), loadJobs(0)]);
        }
      }
    }
    const pendingEntries = uploadEntries.value.filter((entry) => entry.job?.status === "queued" || entry.job?.status === "analyzing");
    let newResult = false;
    for (const entry of pendingEntries) {
      const id = entry.job!.import_id;
      try {
        const job = await request<ImportJob>(`/imports/${id}`);
        if (disposed) return;
        if (entry.job?.import_id === id) entry.job = job;
        if (job.status === "completed") newResult = true;
      } catch (reason) {
        if (reason instanceof APIError && reason.status === 404 && entry.job?.import_id === id) {
          entry.validation = "此导入记录已删除";
          entry.job = null;
        } else throw reason;
      }
    }
    if (newResult) await loadHistory();
    if (
      view.value === "tasks" ||
      view.value === "admin-tasks" ||
      jobs.value.items.some((job) =>
        ["queued", "analyzing"].includes(job.status),
      )
    ) {
      const wasPending = jobs.value.items.some((job) =>
        ["queued", "analyzing"].includes(job.status),
      );
      await loadJobs();
      if (wasPending) await loadHistory();
    }
    connectionError.value = "";
  } catch (reason) {
    connectionError.value = `状态刷新失败：${message(reason)}`;
  } finally {
    polling = false;
  }
}

async function initialize() {
  disposed = false;
  await refresh();
  void loadNodes().catch(() => {});
  const restored = jobs.value.items.find((job) =>
    ["queued", "analyzing"].includes(job.status),
  );
  if (restored) currentJob.value = restored;
}

function dispose() {
  disposed = true;
  cancelAnalysis();
}

watch(
  () => route.name,
  (name) => {
    const current = (name as ViewName) || "home";
    routeView.value = current;
    if (current === "history" || current === "admin-history") void run(() => loadHistory());
    else if (current === "tasks" || current === "admin-tasks") void run(() => loadJobs());
    else if (current === "monitor") {
      restoreMonitorNode();
      void loadNodes().catch(() => {});
    }
  },
);
return {
  view,
  navigate,
  analysisTab,
  ipOpened,
  ipDrill,
  ipDrillSide,
  eventDrill,
  addressEditor,
  nodes,
  sourceNodeId,
  monitorNodeId,
  captureNodes,
  monitorPrefix,
  recentMonitorNodes,
  chooseMonitorNode,
  restoreMonitorNode,
  openContinuous,
  sourceName,
  apiPrefix,
  pageTitle,
  pageDescription,
  scoped,
  historyVersion,
  sourceGeneration,
  nodeRegistryVersion,
  loadNodes,
  updateNodes,
  switchSource,
  openAnalysis,
  openRemoteCapture,
  packetFlowId,
  openIps,
  drillIp,
  showEvidence,
  returnEvents,
  addressSaved,
  showPackets,
  recentCaptures,
  removalTarget,
  removalNotice,
  historySelection,
  historyReport,
  historySelectionError,
  historyExportBusy,
  historySelectionVersion,
  openRemoval,
  afterRemoval,
  health,
  connectionError,
  error,
  history,
  selectableHistory,
  historyPageSelected,
  fullHistoryPage,
  selectHistory,
  checkHistory,
  exportHistory,
  jobs,
  capture,
  selectedId,
  monitorStates,
  analysisKind,
  scopeTick,
  rangeRevision,
  windowPreset,
  autoRefresh,
  analysisRoot,
  monitorQueryBase,
  analysisRange,
  scopeRefreshState,
  scopeError,
  fixedHistory,
  chartRange,
  brushing,
  chartSelection,
  updateWindow,
  scopeRequest,
  scopeDataVersion,
  scopeController,
  flowController,
  trafficController,
  cancelAnalysis,
  monitorSummary,
  refreshScope,
  openMonitor,
  loading,
  captureLoading,
  flowLoading,
  trafficLoading,
  flows,
  flowSize,
  historySize,
  flowSort,
  historySort,
  traffic,
  unfilteredFlowCount,
  filters,
  appliedFilters,
  range,
  appliedRange,
  trafficDirection,
  metric,
  showUpload,
  uploadBusy,
  uploadError,
  uploadEntries,
  uploadOptions,
  uploadReady,
  fileInput,
  sourceLabel,
  localIps,
  offlineMode,
  reclaimMetadata,
  dragging,
  currentJob,
  modal,
  previousFocus,
  polling,
  disposed,
  summaryVersion,
  flowVersion,
  trafficVersion,
  timezone,
  pending,
  activeFilters,
  duration,
  peak,
  visiblePackets,
  message,
  loadHistory,
  loadJobs,
  run,
  timeParams,
  rangeKey,
  shownFlowCount,
  loadedFlowRange,
  loadedFlowTick,
  loadFlows,
  trafficGrainOverride,
  trafficInterval,
  loadTraffic,
  selectCapture,
  applyFilters,
  resetFilters,
  applyRange,
  commitSelection,
  selectTimeline,
  pinViewport,
  interactTimeline,
  changePreset,
  resumeLive,
  sortFlows,
  sortHistory,
  chooseFiles,
  fileChange,
  dropFile,
  openUpload,
  closeUpload,
  trapFocus,
  upload,
  retryUpload,
  openImport,
  refresh,
  pollJobs,
  initialize,
  dispose,
  APIError,
  request,
  query,
  querySignal,
  importRequestId,
  number,
  bytes,
  date,
  directions,
  states,
  offlineLevel,
  offlineReason,
  localIpReason,
  unknownDirection,
  checkedPage,
  nextSort,
  usePageSize,
  batchStates,
  captureSelectionLimit,
  exportArchive,
};
});

export type WorkspaceStore = ReturnType<typeof useWorkspaceStore>;
