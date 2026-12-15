<script setup lang="ts">
declare const __MONITOR_VERSION__: string;
const appVersion = __MONITOR_VERSION__;
import { offlineLevel, offlineReason, type OfflineMode } from "./offline-analysis";
import { localIpReason, unknownDirection } from "./local-addresses";
import ParticipationNote from "./components/ParticipationNote.vue";
import {
  computed,
  defineAsyncComponent,
  nextTick,
  onMounted,
  onUnmounted,
  reactive,
  ref,
  watch,
} from "vue";
import Icon from "./components/AppIcon.vue";
import TrafficChart from "./components/TrafficChart.vue";
import PageControls from "./components/PageControls.vue";
import SortHeader from "./components/SortHeader.vue";
import { checkedPage, nextSort, usePageSize, type Sort } from "./table-query";
import { localInput, trafficGrain, type AxisRange, type TimeRange } from "./analysis-time";
import PacketExplorer from "./components/PacketExplorer.vue";
import IpExplorer from "./components/IpExplorer.vue";
import IpLabel from "./components/IpLabel.vue";
import GeoIpProvenance from "./components/GeoIpProvenance.vue";
import AddressBookEditor from "./components/AddressBookEditor.vue";
import DetectionRules from "./components/DetectionRules.vue";
import DetectionEvents from "./components/DetectionEvents.vue";
import type { DetectionEvent } from "./detection-ui";
import RuntimeStatus from "./components/RuntimeStatus.vue";
import NodeManager from "./components/NodeManager.vue";
import RuleManager from "./components/RuleManager.vue";
import CaptureAlerts from "./components/CaptureAlerts.vue";
import CaptureRemoval from "./components/CaptureRemoval.vue";
import { batchStates, captureSelectionLimit, exportArchive, type BatchResult } from "./batch-files";
import MonitorView from "./components/MonitorView.vue";
import StoragePolicy from "./components/StoragePolicy.vue";
import AgentInstaller from "./components/AgentInstaller.vue";
import CoverageBanner from "./components/CoverageBanner.vue";
const CaptureInsights = defineAsyncComponent(
  () => import("./components/CaptureInsights.vue"),
);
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
} from "./api";

const view = ref<
  "analysis" | "history" | "tasks" | "nodes" | "rules" | "monitor" | "storage"
>("analysis");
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
defineProps<{ authenticated?: boolean }>();
const emit = defineEmits<{ logout: [] }>();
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
      analysis: sourceNodeId.value ? "节点流量分析" : "离线流量分析",
      history: "历史批次",
      tasks: "导入任务",
      nodes: "节点管理",
      rules: "告警规则",
      monitor: "持续监控",
      storage: "存储策略",
    })[view.value],
);
const pageDescription = computed(
  () =>
    ({
      analysis: "从每一个数据包，读懂网络的运行轨迹。",
      history: "回看每次采集，随时继续分析。",
      tasks: "追踪本地文件导入进度，查看解析结果。",
      nodes: "连接采集节点，统一管理网络观测。",
      rules: "用明确的阈值，定位流量变化。",
      monitor: "连续观察节点流量，追踪分段、延迟与采集缺口。",
      storage: "查看容量、保留目标和磁盘水位。",
    })[view.value],
);
const scoped = (path: string, nodeId = sourceNodeId.value) =>
  (nodeId ? `/nodes/${nodeId}` : "") + path;
let historyVersion = 0,
  sourceGeneration = 0,
  nodeRegistryVersion = 0;
async function loadNodes(refresh = true) {
  const version = ++nodeRegistryVersion;
  const data = await request<{ items: NodeInfo[] }>(
    refresh ? "/nodes" : "/nodes?refresh=false",
  );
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
  if (["rules", "nodes", "monitor", "storage"].includes(previousView)) {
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
    if (previousView === "history") return;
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
    node === sourceNodeId.value && view.value === "analysis";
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
const flowSize = usePageSize("flows", 10);
const historySize = usePageSize("history", 10);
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
let poll: ReturnType<typeof setInterval> | undefined;
let scopePoll: ReturnType<typeof setInterval> | undefined;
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
  const data = await checkedPage((pageOffset) => request<Page<HistoryCapture>>(
    scoped(`/captures${query({ limit: historySize.value, offset: pageOffset, include_monitors: "true", ...sort })}`, nodeId),
  ), offset, sort);
  if (version !== historyVersion || nodeId !== sourceNodeId.value) return;
  history.value = data;
  if (offset === 0 && !sort) recentCaptures.value = history.value.items.slice(0, 4);
}
async function loadJobs(offset = jobs.value.offset) {
  jobs.value = await request<Page<ImportJob>>(
    `/imports${query({ limit: 10, offset })}`,
  );
}
async function run(action: () => Promise<unknown>) {
  error.value = "";
  try {
    await action();
  } catch (reason) {
    error.value = message(reason);
  }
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
    health.value = await request<Health>("/health");
    connectionError.value = "";
    await Promise.all([loadHistory(), loadJobs()]);
    if (
      !selectedId.value &&
      history.value.items[0] &&
      view.value === "analysis"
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
onMounted(async () => {
  await refresh();
  void loadNodes().catch(() => {});
  const restored = jobs.value.items.find((job) =>
    ["queued", "analyzing"].includes(job.status),
  );
  if (restored) currentJob.value = restored;
  poll = setInterval(() => {
    void pollJobs();
  }, 1500);
  scopePoll = setInterval(() => {
    if (
      view.value === "analysis" &&
      analysisKind.value === "monitor" &&
      autoRefresh.value
    )
      void refreshScope("automatic");
  }, 2000);
});
onUnmounted(() => {
  disposed = true;
  cancelAnalysis();
  if (poll) clearInterval(poll);
  if (scopePoll) clearInterval(scopePoll);
});
</script>

<template>
  <div class="app-shell">
    <aside class="sidebar">
      <a class="brand" href="#" @click.prevent="openAnalysis"
        ><span class="brand-mark"><Icon name="pulse" :size="25" /></span
        ><span>流量观测台<small>NETWORK OBSERVATORY</small></span></a
      >
      <div class="workspace-label">工作空间 <span>本地</span></div>
      <nav class="primary-nav" aria-label="主导航">
        <button
          aria-label="流量分析"
          :class="{ active: view === 'analysis' }"
          @click="openAnalysis"
        >
          <Icon name="dashboard" />流量分析<Icon
            class="nav-arrow"
            name="chevron"
            :size="15"
          />
        </button>
        <button
          aria-label="历史批次"
          :class="{ active: view === 'history' }"
          @click="
            view = 'history';
            run(() => loadHistory());
          "
        >
          <Icon name="history" />历史批次<span class="nav-count">{{
            history.total
          }}</span>
        </button>
        <button
          aria-label="导入任务"
          :class="{ active: view === 'tasks' }"
          @click="
            view = 'tasks';
            run(() => loadJobs());
          "
        >
          <Icon name="tasks" />导入任务<span
            v-if="pending"
            class="status-dot"
          />
        </button>
        <button
          aria-label="节点管理"
          :class="{ active: view === 'nodes' }"
          @click="view = 'nodes'"
        >
          <Icon name="network" />节点管理
        </button>
        <button
          aria-label="告警规则"
          :class="{ active: view === 'rules' }"
          @click="view = 'rules'"
        >
          <Icon name="filter" />告警规则
        </button>
        <button
          aria-label="持续监控"
          :class="{ active: view === 'monitor' }"
          @click="openContinuous"
        >
          <Icon name="pulse" />持续监控
        </button>
        <button
          aria-label="存储策略"
          :class="{ active: view === 'storage' }"
          @click="view = 'storage'"
        >
          <Icon name="tasks" />存储策略
        </button>
      </nav>
      <div class="sidebar-section">
        <span>{{ sourceNodeId ? "最近采集" : "最近导入" }}</span><button
          class="icon-button"
          aria-label="刷新历史"
          @click="run(() => loadHistory(0))"
        >
          <Icon name="refresh" :size="14" />
        </button>
      </div>
      <div class="recent-list">
        <button
          v-for="item in recentCaptures"
          :key="item.capture_id"
          class="recent-item"
          :class="{ selected: selectedId === item.capture_id }"
          @click="selectCapture(item.capture_id, sourceNodeId, item.analysis_kind)"
        >
          <Icon name="file" :size="17" /><span
            ><strong :title="item.filename">{{ item.filename }}</strong
            ><small>{{ date(item.created_at) }}</small></span
          >
        </button>
        <p v-if="!recentCaptures.length" class="sidebar-empty">
          导入后，在这里快速访问
        </p>
      </div>
      <div class="sidebar-bottom">
        <div class="local-node">
          <span class="node-icon"><Icon name="network" :size="20" /></span
          ><span
            >本地分析节点<small
              ><i
                class="status-dot"
                :class="{ offline: !health?.analysis_ready }"
              />{{
                health?.analysis_ready ? "解析服务就绪" : "解析服务未就绪"
              }}</small
            ></span
          >
        </div>
        <div class="version">网络观测工作空间 <span>v{{ appVersion }}</span></div>
      </div>
    </aside>

    <div class="main-shell">
      <header class="topbar">
        <div class="breadcrumb">
          工作空间<Icon name="chevron" :size="13" /><strong>{{
            view === "analysis" ? "流量分析" : pageTitle
          }}</strong>
        </div>
        <div class="topbar-right">
          <span class="service-status"
            ><i
              class="status-dot"
              :class="{ offline: !health?.analysis_ready }"
            />{{ health?.analysis_ready ? "分析引擎在线" : "服务待检查" }}</span
          ><button
            v-if="authenticated"
            class="text-button"
            @click="emit('logout')"
          >
            退出登录</button
          ><span class="avatar">本</span>
        </div>
      </header>
      <main>
        <div class="page-heading">
          <div>
            <div class="eyebrow">TRAFFIC INSIGHTS</div>
            <h1>
              {{ pageTitle }}
            </h1>
            <p>
              {{ pageDescription }}
            </p>
          </div>
          <button
            class="button primary"
            :disabled="!health?.analysis_ready"
            @click="openUpload"
          >
            <Icon name="upload" :size="18" />{{
              sourceNodeId ? "导入本地文件" : "导入抓包文件"
            }}
          </button>
        </div>
        <div v-if="error || connectionError" class="notice error" role="alert">
          <Icon name="info" :size="18" /><span>{{
            error || connectionError
          }}</span
          ><button class="text-button" @click="refresh">重新连接</button
          ><button
            class="icon-button"
            aria-label="关闭提示"
            @click="
              error = '';
              connectionError = '';
            "
          >
            <Icon name="close" :size="16" />
          </button>
        </div>
        <div
          v-if="health && !health.analysis_ready"
          class="notice warning"
          role="alert"
        >
          <Icon name="info" :size="18" /><span
            >{{ health.tshark.message }}。本地导入不可用，历史结果和远程节点仍可访问。请在节点管理中检查运行环境。</span
          >
        </div>
        <div
          v-if="currentJob"
          class="notice job-notice"
          :class="{ error: currentJob.status === 'failed' }"
          role="status"
        >
          <span v-if="pending" class="spinner" /><Icon
            v-else
            :name="currentJob.status === 'completed' ? 'check' : 'info'"
            :size="18"
          /><span
            ><strong>{{ states[currentJob.status] }}</strong> ·
            {{ currentJob.filename
            }}<template v-if="currentJob.status === 'analyzing'">
              · 已读取 {{ number(currentJob.processed_packets) }} 个包</template
            ><template v-if="currentJob.error">
              · {{ currentJob.error.message }}</template
            ></span
          ><button
            v-if="!pending"
            class="icon-button"
            aria-label="关闭任务提示"
            @click="currentJob = null"
          >
            <Icon name="close" :size="16" />
          </button>
        </div>

        <div
          v-if="
            ['analysis', 'history', 'rules', 'monitor', 'storage'].includes(
              view,
            )
          "
          v-show="view !== 'monitor' || captureNodes.length > 0"
          class="source-switch"
        >
          <label
            ><Icon name="network" :size="16" />数据来源<select
              :value="view === 'monitor' ? monitorNodeId : sourceNodeId"
              aria-label="数据来源"
              @change="view === 'monitor'
                ? chooseMonitorNode(($event.target as HTMLSelectElement).value)
                : switchSource(($event.target as HTMLSelectElement).value)"
            >
              <option v-if="view !== 'monitor'" value="">本地面板</option>
              <option
                v-for="node in (view === 'monitor' ? captureNodes : nodes)"
                :key="node.node_id"
                :value="node.node_id"
              >
                {{ node.name
                }}{{ node.reachability === "online" ? "" : " · 暂不可达" }}
              </option>
            </select></label
          ><span>{{
            (view === 'monitor' ? monitorNodeId : sourceNodeId)
              ? "采集与原始数据保存在该节点"
              : "手动上传文件的本地分析结果"
          }}</span>
        </div>
        <template v-if="view === 'analysis'">
          <div
            v-if="loading || captureLoading"
            class="panel initial-loading"
            role="status"
          >
            <span class="spinner" />正在加载分析结果…
          </div>
          <div v-else-if="!capture" class="panel welcome-panel">
            <div class="welcome-icon"><Icon name="pulse" :size="36" /></div>
            <span class="eyebrow">YOUR NETWORK, IN FOCUS</span>
            <h2>
              {{
                sourceNodeId ? "该节点暂无已完成的采集" : "让网络流量变得清晰"
              }}
            </h2>
            <p>
              <template v-if="sourceNodeId"
                >在节点管理中创建采集任务。完成后即可在这里查看流、曲线和数据包。</template
              >
              <template v-else
                >导入一份 PCAP / PCAPNG 文件，查看双向会话与秒级流量。<br />分析记录自动保存，下次打开即可继续。</template
              >
            </p>
            <button
              class="button primary"
              :disabled="!sourceNodeId && !health?.analysis_ready"
              @click="sourceNodeId ? (view = 'nodes') : openUpload()"
            >
              <Icon :name="sourceNodeId ? 'network' : 'upload'" :size="18" />{{
                sourceNodeId ? "前往节点管理" : "导入第一份抓包文件"
              }}</button
            ><small>支持 IPv4 / IPv6 · TCP / UDP</small>
          </div>
          <template v-else>
            <section class="capture-bar" aria-label="当前批次">
              <span class="file-icon"><Icon name="file" :size="22" /></span>
              <div class="capture-name">
                <strong :title="capture.filename">{{
                  capture.filename
                }}</strong><span
                  >{{ capture.source_label || "手动导入" }}<b>·</b
                  >{{ date(capture.start_time) }} —
                  {{ date(capture.end_time, true) }}</span
                >
              </div>
              <span class="badge green"
                ><i class="status-dot" />{{
                  analysisKind === "monitor"
                    ? monitorStates[capture.monitor_status || "completed"]
                    : "已完成"
                }}</span
              ><button
                class="text-button change-capture"
                @click="view = 'history'"
              >
                切换批次<Icon name="down" :size="14" />
              </button>
            </section>
            <div v-if="analysisKind === 'monitor'" class="scope-window panel">
              <label
                >分析时间范围<select
                  v-model="windowPreset"
                  aria-label="分析时间范围"
                  @change="changePreset"
                >
                  <option value="300">最近 5 分钟</option>
                  <option value="3600">最近 1 小时</option>
                  <option value="86400">最近 24 小时</option>
                  <option value="604800">最近 7 天</option>
                  <option value="custom">自定义时间范围</option>
                </select></label
              ><label
                ><input
                  v-model="autoRefresh"
                  type="checkbox"
                  aria-label="自动刷新分析"
                  :disabled="fixedHistory"
                />{{ fixedHistory ? "固定历史窗口" : "每 2 秒检查更新" }}</label
              ><button class="button small" @click="refreshScope()">
                刷新分析
              </button>
              <button v-if="fixedHistory" class="button primary small" @click="resumeLive">回到实时</button>
              <span v-if="scopeRefreshState === 'manual'" role="status">正在查询…</span>
              <span v-if="scopeError" class="notice error" role="alert">{{ scopeError }}</span>
              <template v-if="windowPreset === 'custom'">
                <label
                  >开始<input
                    v-model="range.start"
                    type="datetime-local"
                    step="0.001"
                    aria-label="工作区开始时间"
                /></label>
                <label
                  >结束（不含）<input
                    v-model="range.end"
                    type="datetime-local"
                    step="0.001"
                    aria-label="工作区结束时间（不含）"
                /></label>
                <button class="button primary small" @click="applyRange()">
                  应用工作区时间
                </button>
              </template>
            </div>
            <CoverageBanner
              v-if="capture.coverage"
              :coverage="capture.coverage"
              :detail-path="analysisKind === 'monitor' ? scoped(analysisRoot() + '/coverage' + query(timeParams())) : undefined"
            />
            <section class="metrics" aria-label="批次摘要">
              <article class="metric-card">
                <div class="metric-title">
                  数据包总数<span class="metric-icon"
                    ><Icon name="network" :size="18"
                  /></span>
                </div>
                <div class="metric-value">
                  {{
                    capture.coverage?.totals_available === false
                      ? "不可用"
                      : number(capture.total_packet_count)
                  }}<small>包</small>
                </div>
                <div class="metric-foot">
                  <span class="tiny-dot" />{{
                    capture.analysis_statistics_available === false
                      ? "不可用"
                      : number(capture.analyzed_packet_count)
                  }}
                  {{ capture.offline_analysis ? "包含可识别的 TCP／UDP 端点" : "包纳入流统计" }}
                </div>
              </article>
              <article class="metric-card">
                <div class="metric-title">
                  原始帧总流量<span class="metric-icon"
                    ><Icon name="pulse" :size="18"
                  /></span>
                </div>
                <div class="metric-value">
                  {{
                    capture.coverage?.totals_available === false
                      ? "不可用"
                      : bytes(capture.total_byte_count).split(" ")[0]
                  }}<small>{{
                    capture.coverage?.totals_available === false
                      ? ""
                      : bytes(capture.total_byte_count).split(" ")[1]
                  }}</small>
                </div>
                <div class="metric-foot">按抓包记录中的原始帧长统计</div>
              </article>
              <article class="metric-card">
                <div class="metric-title">
                  双向会话<span class="metric-icon"
                    ><Icon name="dashboard" :size="18"
                  /></span>
                </div>
                <div class="metric-value">
                  {{
                    (!capture.metadata_available && capture.offline_analysis) ? "不可用" : shownFlowCount == null ? "—" : capture.analysis_statistics_available === false
                      ? "仅保留 " + number(shownFlowCount)
                      : number(shownFlowCount)
                  }}<small v-if="shownFlowCount != null && (capture.metadata_available || !capture.offline_analysis)">组</small>
                </div>
                <div class="metric-foot">
                  {{
                    analysisKind === "monitor"
                      ? "跨分段按双向五元组聚合"
                      : "按批次内双向五元组聚合"
                  }}
                </div>
              </article>
              <article class="metric-card">
                <div class="metric-title">
                  采集持续时间<span class="metric-icon"
                    ><Icon name="clock" :size="18"
                  /></span>
                </div>
                <div class="metric-value">{{ duration }}<small>秒</small></div>
                <div class="metric-foot">
                  {{
                    analysisKind === "monitor"
                      ? "已解析采集文件覆盖的时间跨度"
                      : "首包至末包的时间跨度"
                  }}
                </div>
              </article>
            </section>
            <div v-if="capture.offline_analysis?.published" class="notice" aria-label="分析完整度">
              <strong>{{ offlineLevel[capture.offline_analysis.published] }}</strong>
              <span v-if="capture.offline_analysis.reason"> · {{ offlineReason(capture.offline_analysis.reason) }}</span>
              <div>
                原包 {{ capture.offline_analysis.retained?.raw || "不可用" }} ·
                逐包索引 {{ capture.offline_analysis.retained?.packets ? "可用" : "不可用" }} ·
                会话明细 {{ capture.offline_analysis.retained?.flows ? "可用" : "不可用" }} ·
                曲线粒度 {{ capture.traffic_resolutions?.length ? capture.traffic_resolutions.join("／") + " 秒" : "不可用" }}
              </div>
              <div v-if="!capture.offline_analysis.retained?.packets">
                聚合统计按原始帧统计。逐包筛选不可用，异常检测依据独立留存的特征评估。
              </div>
              <div v-if="capture.offline_analysis.thresholds === 'unavailable'">当前批次的速率阈值未评估。</div>
            </div>
            <div class="capture-context">
              <Icon name="info" :size="15" /><span
                >本机 IP：<strong>{{
                  [...capture.local_ips, ...(capture.local_networks || [])].join("、") || localIpReason(capture.local_ip_status?.reason) || "未指定，方向记为未知"
                }}</strong
                ><span class="context-divider">|</span>未纳入统计：{{
                  capture.analysis_statistics_available === false
                    ? "不可用"
                    : number(capture.skipped_packet_count)
                }}
                包<template v-if="unknownDirection(capture.direction_statistics)">
                  <span class="context-divider">|</span>{{ unknownDirection(capture.direction_statistics) }}
                </template><span v-if="!capture.raw_available" class="context-divider"
                  >|</span
                ><span v-if="!capture.raw_available"
                  >原始文件已清理，汇总结果保留</span
                ></span
              >
            </div>

            <p class="capture-context">
              原包层：{{
                capture.raw_available
                  ? capture.raw_layer === "mixed"
                    ? "按分段保留"
                    : capture.raw_layer || "L0"
                  : "不可用"
              }}<span v-if="capture.raw_layer === 'L1'">
                · 每包最多保留 {{ capture.raw_snaplen }} B</span
              >。会话按批次双向五元组聚合，可能合并重复连接；TCP Flags
              可在包元数据中查询。工具丢包计数{{
                capture.tool_statistics?.available
                  ? "见下方实测值"
                  : "不可用（未估算）"
              }}。
            </p>
            <p
              v-if="capture.tool_statistics?.available"
              class="capture-context"
            >
              <span
                v-for="(counter, i) in capture.tool_statistics.interfaces"
                :key="i"
                >接口 {{ i }}：接收 {{ counter.received ?? "不可用" }}，接口丢弃
                {{ counter.interface_dropped ?? "不可用" }}，系统丢弃
                {{ counter.os_dropped ?? "不可用" }}。</span
              >
            </p>
            <p
              v-if="capture.metadata_available === false && !capture.offline_analysis"
              class="notice warning"
            >
              逐包元数据与会话记录已回收；仍在保留期的聚合可继续查询。
            </p>
            <div class="analysis-tabs" role="tablist" aria-label="分析视图">
              <button
                role="tab"
                :aria-selected="analysisTab === 'overview'"
                :class="{ active: analysisTab === 'overview' }"
                @click="analysisTab = 'overview'"
              >
                <Icon name="pulse" :size="16" />流量概览
              </button>
              <button
                role="tab"
                :aria-selected="analysisTab === 'packets'"
                :class="{ active: analysisTab === 'packets' }"
                @click="showPackets()"
              >
                <Icon name="file" :size="16" />数据包浏览<span>{{
                  capture.coverage?.totals_available === false
                    ? "不可用"
                    : number(capture.total_packet_count)
                }}</span>
              </button>
              <button
                role="tab"
                :aria-selected="analysisTab === 'insights'"
                :class="{ active: analysisTab === 'insights' }"
                @click="analysisTab = 'insights'"
              >
                <Icon name="chart" :size="16" />协议分布与 Top N
              </button>
              <button
                role="tab"
                :aria-selected="analysisTab === 'ips'"
                :class="{ active: analysisTab === 'ips' }"
                @click="openIps"
              >
                <Icon name="network" :size="16" />IP 维度
              </button>
              <button
                role="tab"
                :aria-selected="analysisTab === 'alerts'"
                :class="{ active: analysisTab === 'alerts' }"
                @click="analysisTab = 'alerts'"
              >
                <Icon name="filter" :size="16" />阈值告警<span>{{
                  capture.offline_analysis?.thresholds === "unavailable" ? "不可评估" : number(capture.alert_count || 0)
                }}</span>
              </button>
              <button role="tab" :aria-selected="analysisTab === 'events'" :class="{ active: analysisTab === 'events' }"
                @click="returnEvents"><Icon name="search" :size="16" />异常事件</button>
            </div>
              <section
                class="panel traffic-panel"
                aria-labelledby="traffic-title"
              >
                <div class="panel-header">
                  <div>
                    <h2 id="traffic-title">
                      流量趋势<span class="label-subtle"
                        >{{ trafficInterval }} 秒粒度</span
                      >
                    </h2>
                    <p>按每个包的实际采集时间统计</p>
                  </div>
                  <div class="chart-controls">
                    <select
                      v-model="trafficGrainOverride"
                      aria-label="历史曲线粒度"
                      @change="run(() => loadTraffic())"
                    >
                      <option :value="null">自动粒度</option>
                      <option :value="1">秒级</option>
                      <option :value="60">分钟级</option>
                      <option :value="3600">小时级</option>
                    </select>
                    <select
                      v-model="trafficDirection"
                      aria-label="曲线包方向"
                      @change="run(() => loadTraffic())"
                    >
                      <option value="">全部包方向</option>
                      <option
                        v-for="(label, key) in directions"
                        :key="key"
                        :value="key"
                      >
                        {{ label }}
                      </option>
                    </select>
                    <div class="segmented" aria-label="曲线计数">
                      <button
                        :class="{ active: metric === 'bytes' }"
                        @click="metric = 'bytes'"
                      >
                        流量</button
                      ><button
                        :class="{ active: metric === 'packets' }"
                        @click="metric = 'packets'"
                      >
                        包数
                      </button>
                    </div>
                  </div>
                </div>
                <form v-if="analysisKind !== 'monitor'" class="time-range" @submit.prevent="applyRange()">
                  <Icon name="clock" :size="15" /><label
                    >开始<input
                      v-model="range.start"
                      type="datetime-local"
                      step="0.001"
                      aria-label="开始时间" /></label
                  ><span>至</span
                  ><label
                    >结束<input
                      v-model="range.end"
                      type="datetime-local"
                      step="0.001"
                      aria-label="结束时间（不含）" /></label
                  ><button class="text-button" type="submit">应用</button
                  ><button
                    class="text-button muted"
                    type="button"
                    @click="applyRange(true)"
                  >
                    全部时间</button
                  ><span class="timezone">{{ timezone }}</span>
                </form>
                <div
                  class="chart-wrap"
                  :class="{ updating: trafficLoading }"
                  :aria-busy="trafficLoading"
                >
                  <TrafficChart
                    :key="sourceNodeId + ':' + analysisKind + ':' + selectedId"
                    :points="traffic?.items || []"
                    :layers="traffic?.retention"
                    :truncated="traffic?.retention_truncated"
                    :metric="metric"
                    :interval-seconds="trafficInterval"
                    :respect-gaps="analysisKind === 'monitor'"
                    :selection="chartSelection"
                    brush
                    @selection="selectTimeline"
                    @interacting="interactTimeline"
                  />
                </div>
                <ParticipationNote :evidence="traffic?.participation" />
                <div class="chart-footer">
                  <span
                    ><i class="legend-dot" />{{
                      trafficDirection
                        ? directions[trafficDirection as Direction]
                        : "全部包方向"
                    }}<b>·</b>当前页 {{ number(visiblePackets) }} 包<b>·</b>峰值
                    {{ bytes(peak) }} /
                    {{
                      trafficInterval === 60
                        ? "min"
                        : trafficInterval === 3600
                          ? "h"
                          : "s"
                    }}</span
                  >
                  <div
                    v-if="traffic && traffic.total > traffic.limit"
                    class="pagination compact"
                  >
                    <button
                      class="icon-button"
                      :disabled="traffic.offset === 0 || trafficLoading"
                      aria-label="上一时段"
                      @click="
                        run(() => loadTraffic(traffic!.offset - traffic!.limit))
                      "
                    >
                      ‹</button
                    ><span
                      >{{ traffic.offset + 1 }}–{{
                        Math.min(traffic.offset + traffic.limit, traffic.total)
                      }}
                      / {{ traffic.total }} 秒</span
                    ><button
                      class="icon-button"
                      :disabled="
                        traffic.offset + traffic.limit >= traffic.total ||
                        trafficLoading
                      "
                      aria-label="下一时段"
                      @click="
                        run(() => loadTraffic(traffic!.offset + traffic!.limit))
                      "
                    >
                      ›
                    </button>
                  </div>
                  <span v-else class="muted">{{
                    analysisKind === "monitor"
                      ? "已确认覆盖的空闲桶补零；待解析、中断及过期区间断开"
                      : "覆盖范围内的空秒补零"
                  }}</span>
                </div>
              </section>

            <p v-if="ipDrill && (analysisTab === 'overview' || analysisTab === 'packets')" class="notice">
              IP {{ ipDrill }}
              <button v-if="eventDrill" class="text-button" @click="returnEvents">返回异常事件</button>
              <button v-else class="text-button" @click="openIps">返回 IP 列表</button>
            </p>
            <IpExplorer v-if="ipOpened" v-show="analysisTab === 'ips'" :key="sourceNodeId + capture.capture_id"
              :root="scoped(analysisRoot())" :scope="analysisRange" :active="analysisTab === 'ips'"
              :tick="scopeTick" :revision="rangeRevision" @drill="drillIp" @edit="addressEditor = $event" />
            <template v-if="analysisTab === 'overview'">
              <ParticipationNote :evidence="flows.participation" :empty="flows.total === 0" />
    <section class="panel flows-panel" aria-labelledby="flows-title">
                <div class="panel-header">
                  <div>
                    <h2 id="flows-title">
                      双向会话<span class="count-pill">{{
                        number(flows.total)
                      }}</span>
                    </h2>
                    <p>方向按 TCP SYN 发起方判定<span v-if="appliedRange.start || appliedRange.end"> · 包数与字节数按选区聚合</span></p>
                  </div>
                  <span class="label-subtle">IPv4 / IPv6 · TCP / UDP</span>
                </div>
                <GeoIpProvenance :datasets="flows.geoip_status" />
                <form class="flow-filters" @submit.prevent="applyFilters">
                  <div class="search-field">
                    <Icon name="search" :size="17" /><input
                      v-model="filters.ip"
                      placeholder="筛选 IP 地址"
                      aria-label="筛选 IP 地址"
                    />
                  </div>
                  <input
                    v-model="filters.port"
                    class="port-input"
                    inputmode="numeric"
                    placeholder="端口"
                    aria-label="筛选端口"
                  /><select v-model="filters.protocol" aria-label="筛选协议">
                    <option value="">全部协议</option>
                    <option>TCP</option>
                    <option>UDP</option></select
                  ><select
                    v-model="filters.direction"
                    aria-label="筛选会话发起方向"
                  >
                    <option value="">全部发起方向</option>
                    <option
                      v-for="(label, key) in directions"
                      :key="key"
                      :value="key"
                    >
                      {{ label }}
                    </option></select
                  ><button
                    class="button small"
                    type="submit"
                    :disabled="flowLoading"
                  >
                    <Icon name="filter" :size="15" />筛选</button
                  ><button
                    v-if="activeFilters"
                    type="button"
                    class="text-button"
                    @click="resetFilters"
                  >
                    重置 {{ activeFilters }}
                  </button>
                  <button v-if="flowSort" type="button" class="text-button" @click="sortFlows()">默认顺序</button>
                </form>
                <div
                  class="table-scroll"
                  :class="{ updating: flowLoading }"
                  :aria-busy="flowLoading"
                >
                  <table class="flow-table">
                    <thead>
                      <tr>
                        <SortHeader :sort="flowSort" :columns="[{ key:'protocol', label:'协议' }]" @sort="sortFlows" />
                        <SortHeader :sort="flowSort" :columns="[{ key:'a_ip', label:'A 地址' }, { key:'a_port', label:'A 端口' }, { key:'b_ip', label:'B 地址' }, { key:'b_port', label:'B 端口' }]" @sort="sortFlows" />
                        <th>会话发起方向</th>
                        <th class="numeric">A → B</th>
                        <th class="numeric">B → A</th>
                        <SortHeader :sort="flowSort" :columns="[{ key:'packet_count', label:'总包数' }, { key:'byte_count', label:'总字节' }]" @sort="sortFlows" />
                        <SortHeader :sort="flowSort" :columns="[{ key:'start_time', label:'首包' }, { key:'end_time', label:'末包' }, { key:'duration', label:'时长' }]" @sort="sortFlows" />
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="flow in flows.items" :key="flow.flow_id">
                        <td>
                          <span
                            class="protocol-badge"
                            :class="flow.protocol.toLowerCase()"
                            >{{ flow.protocol }}</span
                          >
                          <button
                            class="flow-packet-link"
                            :aria-label="`查看会话 ${flow.flow_id} 的数据包`"
                            @click="showPackets(flow.flow_id)"
                          >
                            查看包 ›
                          </button>
                        </td>
                        <td class="endpoints">
                          <div>
                            <i>A</i><IpLabel :ip="flow.a_ip" :note="flow.address_notes?.[flow.a_ip]" :geo="flow.address_geo?.[flow.a_ip]"
                              @edit="addressEditor = $event" /><small>:{{ flow.a_port }}</small>
                          </div>
                          <div>
                            <i>B</i><IpLabel :ip="flow.b_ip" :note="flow.address_notes?.[flow.b_ip]" :geo="flow.address_geo?.[flow.b_ip]"
                              @edit="addressEditor = $event" /><small>:{{ flow.b_port }}</small>
                          </div>
                        </td>
                        <td>
                          <span class="direction" :class="flow.direction"
                            ><i />{{ directions[flow.direction] }}</span
                          >
                        </td>
                        <td class="numeric">
                          <strong>{{ number(flow.a_to_b_packets) }} 包</strong
                          ><small>{{ bytes(flow.a_to_b_bytes) }}</small>
                        </td>
                        <td class="numeric">
                          <strong>{{ number(flow.b_to_a_packets) }} 包</strong
                          ><small>{{ bytes(flow.b_to_a_bytes) }}</small>
                        </td>
                        <td class="numeric total-bytes">
                          <div>{{ bytes(flow.byte_count) }}</div>
                          <small>{{ number(flow.packet_count) }} 包</small>
                        </td>
                        <td class="flow-time">
                          <div>{{ date(flow.start_time, true) }}</div>
                          <small>{{ date(flow.end_time, true) }}</small>
                          <small>{{ Math.max(0, Date.parse(flow.end_time) - Date.parse(flow.start_time)) / 1000 }} 秒</small>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                  <div v-if="!flows.items.length" class="empty">
                    {{
                      flowLoading
                        ? "正在查询…"
                        : "没有符合条件的双向会话，请调整筛选条件。"
                    }}
                  </div>
                </div>
                <div class="table-footer">
                  <span
                    >共 {{ number(flows.total) }} 组会话<span v-if="flows.total"
                      >，当前 {{ flows.offset + 1 }}–{{
                        Math.min(flows.offset + flows.limit, flows.total)
                      }}</span
                    ></span
                  >
                  <PageControls label="会话" :page="flows" :busy="flowLoading" :size="flowSize"
                    @page="run(() => loadFlows($event))" @size="flowSize = $event; run(() => loadFlows())" />
                </div>
              </section>
              <div class="analysis-note">
                <Icon
                  name="info"
                  :size="14"
                />曲线统计包方向，列表筛选会话发起方向；两者独立计算。未指定本机
                IP、未捕获握手或发起方冲突时，方向为未知。
              </div>
            </template>
            <PacketExplorer
              v-else-if="analysisTab === 'packets'"
              :key="capture.capture_id"
              :capture="capture"
              :flow-id="packetFlowId"
              :scope-ip="ipDrill"
              :scope-ip-side="ipDrillSide"
              :scope-port="eventDrill?.port ?? null"
              :api-prefix="apiPrefix"
              :query-base="monitorQueryBase"
              :scope-range="analysisRange"
              :range-revision="rangeRevision"
              :refresh-tick="scopeTick"
              @edit-ip="addressEditor = $event"
            />
            <CaptureInsights
              v-else-if="analysisTab === 'insights'"
              :key="sourceNodeId + capture.capture_id"
              :capture-id="capture.capture_id"
              :api-prefix="apiPrefix"
              :source-name="sourceName"
              :query-base="monitorQueryBase"
              :scope-range="analysisRange"
              :range-revision="rangeRevision"
              :refresh-tick="scopeTick"
            />
            <CaptureAlerts
              v-else-if="analysisTab === 'alerts'"
              :key="sourceNodeId + capture.capture_id"
              :capture-id="capture.capture_id"
              :api-prefix="apiPrefix"
              :query-base="monitorQueryBase"
              :scope-range="analysisRange"
              :range-revision="rangeRevision"
              :refresh-tick="scopeTick"
              @manage-rules="view = 'rules'"
              @evaluated="capture.alert_count = $event"
            />
            <DetectionEvents v-else-if="analysisTab === 'events'" :key="sourceNodeId + capture.capture_id"
              :root="scoped(analysisRoot())" :scope="analysisRange" :tick="scopeTick" :revision="rangeRevision"
              @evidence="showEvidence" @rules="view = 'rules'" />
          </template>
        </template>

        <section v-else-if="view === 'history'" class="panel history-panel">
          <div class="panel-header">
            <div>
              <h2>
                批次与监控任务<span class="count-pill">{{ history.total }}</span>
              </h2>
              <p>持续监控按已解析累计包数排序，逐包留存量随存储策略变化。</p>
            </div>
            <button v-if="historySort" class="text-button" @click="sortHistory()">默认顺序</button>
            <button class="button small" @click="run(() => loadHistory())">
              <Icon name="refresh" :size="15" />刷新
            </button>
          </div>
          <p v-if="removalNotice" class="notice success" role="status">
            {{ removalNotice }}
          </p>
          <div class="batch-toolbar">
            <span>已选 {{ historySelection.size }} / {{ captureSelectionLimit }} 个批次 · {{ sourceName }} · 跨页保留</span>
            <button class="button small" type="button" :disabled="!historySelection.size || historyExportBusy" @click="exportHistory">
              {{ historyExportBusy ? "正在归档…" : "导出所选抓包" }}
            </button>
            <button class="button small" type="button" :disabled="!historySelection.size || historyExportBusy"
              @click="openRemoval([...historySelection.values()], 'raw', true)">批量清理原包</button>
            <button class="button small danger-text" type="button" :disabled="!historySelection.size || historyExportBusy"
              @click="openRemoval([...historySelection.values()], 'batch', true)">批量删除批次</button>
            <button v-if="historySelection.size" class="text-button" type="button" @click="historySelection.clear(); historySelectionError = ''">取消选择</button>
          </div>
          <p v-if="historySelectionError" class="notice error" role="alert">{{ historySelectionError }}</p>
          <details v-if="historyReport.length" open class="batch-report" aria-label="批次处理结果">
            <summary>处理结果 · {{ historyReport.filter((item) => item.status === 'completed').length }} / {{ historyReport.length }} 项完成</summary>
            <ul><li v-for="item in historyReport" :key="item.capture_id">
              {{ item.filename || item.capture_id }} · {{ batchStates[item.status] }}<span v-if="item.message"> · {{ item.message }}</span>
            </li></ul>
          </details>
          <div class="table-scroll">
            <table>
              <thead>
                <tr>
                  <th class="batch-checkbox"><input type="checkbox" aria-label="选择当前页批次"
                    :checked="fullHistoryPage" :indeterminate="historyPageSelected > 0 && !fullHistoryPage"
                    :disabled="!selectableHistory.length || historyExportBusy"
                    @change="checkHistory($event, selectableHistory)" /></th>
                  <th>抓包文件</th>
                  <th>来源 / 本机 IP</th>
                  <SortHeader :sort="historySort" :columns="[{ key:'packet_count', label:'数据包' }]" @sort="sortHistory" />
                  <th class="numeric">双向会话</th>
                  <SortHeader :sort="historySort" :columns="[{ key:'created_at', label:'创建时间' }, { key:'file_size', label:'文件大小' }]" @sort="sortHistory" />
                  <th></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="item in history.items" :key="item.capture_id">
                  <td class="batch-checkbox"><input v-if="item.analysis_kind !== 'monitor'" type="checkbox"
                    :aria-label="`选择批次 ${item.filename}`" :checked="historySelection.has(item.capture_id)"
                    :disabled="historyExportBusy" @change="checkHistory($event, [item])" /></td>
                  <td>
                    <div class="history-filename">
                      <Icon name="file" :size="20" />
                      <div>
                        <strong>{{ item.filename }}</strong>
                        <small v-if="item.analysis_kind === 'monitor'">{{ monitorStates[item.monitor_status || ''] || item.monitor_status || '持续监控' }}</small>
                        <small v-if="item.retained">
                          <template v-if="item.raw_available">原包 {{ number(item.retained.full_raw_segments) }} 段 · 截断 {{ number(item.retained.truncated_raw_segments) }} 段 · 文件 {{ bytes(item.retained.raw_file_bytes) }}</template>
                          <template v-else>当前无留存原包</template>
                        </small>
                        <small v-else-if="item.analysis_kind !== 'monitor'"
                          >{{ bytes(item.file_size) }} ·
                          {{
                            item.removal_pending
                              ? "清理待恢复，可重试"
                              : item.raw_available
                                ? "原包已保留"
                                : "原包已清理"
                          }}</small
                        >
                        <small v-else>{{ item.raw_available ? '原包已保留' : '当前无留存原包' }}</small>
                      </div>
                    </div>
                  </td>
                  <td>
                    <div>{{ item.source_label || "手动导入" }}</div>
                    <small>{{
                      item.local_ips.join("、") || "未指定本机 IP"
                    }}</small>
                  </td>
                  <td class="numeric">
                    <template v-if="item.count_basis === 'cumulative_published_segments'">
                      累计 {{ number(item.total_packet_count) }} 包 · {{ bytes(item.total_byte_count) }}
                      <template v-if="item.retained">
                        <small>逐包留存 {{ number(item.retained.packet_index_packets) }} 包 · {{ bytes(item.retained.packet_index_frame_bytes) }} 帧字节</small>
                        <small v-if="item.retained.flow_only_segments">有会话无逐包 {{ number(item.retained.flow_only_segments) }} 段</small>
                        <small v-if="item.retained.aggregate_only_segments || item.retained.unavailable_statistics_segments">
                          <template v-if="item.retained.aggregate_only_segments">仅聚合 {{ number(item.retained.aggregate_only_segments) }} 段</template>
                          <template v-if="item.retained.aggregate_only_segments && item.retained.unavailable_statistics_segments"> · </template>
                          <template v-if="item.retained.unavailable_statistics_segments">无统计 {{ number(item.retained.unavailable_statistics_segments) }} 段</template>
                        </small>
                      </template>
                    </template>
                    <template v-else>
                      {{ number(item.total_packet_count) }}
                      <small v-if="item.analysis_kind === 'monitor'">可查量（旧版节点）</small>
                    </template>
                  </td>
                  <td class="numeric">{{ item.flow_count == null ? "打开分析查看" : number(item.flow_count) }}</td>
                  <td>{{ date(item.created_at) }}<small v-if="item.analysis_kind !== 'monitor'">{{ bytes(item.file_size) }}</small></td>
                  <td>
                    <button
                      class="text-button"
                      @click="selectCapture(item.capture_id, sourceNodeId, item.analysis_kind)"
                    >
                      查看分析<Icon name="arrow" :size="15" />
                    </button>
                    <div
                      v-if="item.analysis_kind !== 'monitor'"
                      class="history-actions"
                    >
                      <button
                        class="text-button"
                        :disabled="
                          (!item.raw_available && !item.removal_pending) ||
                          item.removal_mode === 'batch'
                        "
                        @click="openRemoval([item], 'raw')"
                      >
                        <Icon name="eraser" :size="14" />清理原包</button
                      ><button
                        class="text-button danger-text"
                        @click="openRemoval([item], 'batch')"
                      >
                        <Icon name="trash" :size="14" />删除批次
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
            <div v-if="!history.items.length" class="empty">
              还没有已完成的批次，导入抓包文件开始分析。
            </div>
          </div>
          <div class="table-footer">
            <span>共 {{ history.total }} 个批次</span>
            <PageControls label="批次" :page="history" :size="historySize"
              @page="run(() => loadHistory($event))" @size="historySize = $event; run(() => loadHistory(0))" />
          </div>
        </section>

        <section v-else-if="view === 'tasks'" class="panel tasks-panel">
          <div class="panel-header">
            <div>
              <h2>
                全部导入任务<span class="count-pill">{{ jobs.total }}</span>
              </h2>
              <p>等待解析 → 正在解析 → 导入完成 · 自动刷新</p>
            </div>
            <button class="button small" @click="run(() => loadJobs())">
              <Icon name="refresh" :size="15" />刷新
            </button>
          </div>
          <div class="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>文件 / 任务 ID</th>
                  <th>导入状态</th>
                  <th class="numeric">已读取包数</th>
                  <th>创建时间</th>
                  <th>结果</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="job in jobs.items" :key="job.import_id">
                  <td>
                    <strong>{{ job.filename }}</strong><small class="job-id">{{
                      job.import_id
                    }}</small>
                  </td>
                  <td>
                    <span
                      class="badge"
                      :class="
                        job.status === 'failed'
                          ? 'red'
                          : job.status === 'completed'
                            ? 'green'
                            : 'amber'
                      "
                      ><span
                        v-if="job.status === 'analyzing'"
                        class="spinner tiny"
                      />{{ states[job.status] }}</span
                    >
                  </td>
                  <td class="numeric">{{ number(job.processed_packets) }}</td>
                  <td>{{ date(job.created_at) }}</td>
                  <td>
                    <button
                      v-if="job.capture_id"
                      class="text-button"
                      @click="selectCapture(job.capture_id, '')"
                    >
                      查看分析<Icon name="arrow" :size="15" /></button
                    ><span v-else-if="job.error" class="job-error">{{
                      job.error.message
                    }}</span
                    ><span v-else class="muted">解析完成后可查询</span>
                  </td>
                </tr>
              </tbody>
            </table>
            <div v-if="!jobs.items.length" class="empty">暂无导入任务。</div>
          </div>
          <div class="table-footer">
            <span>共 {{ jobs.total }} 个任务</span>
            <div class="pagination">
              <button
                :disabled="jobs.offset === 0"
                aria-label="上一页任务"
                @click="run(() => loadJobs(jobs.offset - jobs.limit))"
              >
                ‹</button
              ><span
                >{{ Math.floor(jobs.offset / jobs.limit) + 1 }} /
                {{ Math.max(1, Math.ceil(jobs.total / jobs.limit)) }}</span
              ><button
                :disabled="jobs.offset + jobs.limit >= jobs.total"
                aria-label="下一页任务"
                @click="run(() => loadJobs(jobs.offset + jobs.limit))"
              >
                ›
              </button>
            </div>
          </div>
        </section>
        <template v-else-if="view === 'nodes'"
          ><RuntimeStatus /><NodeManager
            @nodes-changed="updateNodes"
            @open-capture="openRemoteCapture" /><AgentInstaller
            :nodes="nodes"
            @changed="loadNodes(false)"
        /></template>
        <MonitorView
          v-else-if="view === 'monitor'"
          :key="monitorPrefix"
          :api-prefix="monitorPrefix"
          @deploy="view = 'nodes'"
          @open-capture="openRemoteCapture($event, monitorNodeId)"
          @open-monitor="openMonitor"
        />
        <StoragePolicy
          v-else-if="view === 'storage'"
          :key="apiPrefix"
          :api-prefix="apiPrefix"
        />
        <template v-else>
          <RuleManager :key="'threshold' + apiPrefix" :api-prefix="apiPrefix" :source-name="sourceName" />
          <DetectionRules :key="'detection' + apiPrefix" :api-prefix="apiPrefix" />
        </template>
        <footer class="page-footer">
          <span><Icon name="pulse" :size="15" />流量观测台</span
          ><span>离线解析 · 历史留存 · 按需回溯</span>
        </footer>
      </main>
    </div>
    <Teleport to="body"
      ><div v-if="showUpload" class="modal-backdrop" @click.self="closeUpload">
        <section
          ref="modal"
          class="upload-modal"
          role="dialog"
          aria-modal="true"
          aria-labelledby="upload-title"
          tabindex="-1"
          @keydown="trapFocus"
        >
          <div class="modal-header">
            <span class="eyebrow">IMPORT CAPTURE</span
            ><button
              class="icon-button"
              :disabled="uploadBusy"
              aria-label="关闭导入窗口"
              @click="closeUpload"
            >
              <Icon name="close" />
            </button>
          </div>
          <h2 id="upload-title">导入抓包文件</h2>
          <p class="modal-description">
            上传后自动解析，生成独立的历史分析批次。
          </p>
          <form @submit.prevent="upload()">
            <input
              ref="fileInput"
              class="visually-hidden"
              type="file"
              multiple
              accept=".pcap,.pcapng"
              :disabled="uploadBusy"
              tabindex="-1"
              @change="fileChange"
            /><button
              type="button"
              class="dropzone"
              :class="{ dragging, 'has-file': uploadEntries.length }"
              :disabled="uploadBusy"
              @click="fileInput?.click()"
              @dragover.prevent="dragging = true"
              @dragleave.prevent="dragging = false"
              @drop.prevent="dropFile"
            >
              <span class="dropzone-icon"
                ><Icon :name="uploadEntries.length ? 'file' : 'upload'" :size="27" /></span
              ><strong>{{ uploadEntries.length ? `已选择 ${uploadEntries.length} 个文件` : "点击选择文件，或拖拽到这里" }}</strong
              ><small>{{
                uploadEntries.length ? "点击重新选择" : `PCAP / PCAPNG · 最多 20 个 · 单文件 ${bytes(health?.limits.max_upload_bytes || 134217728)}`
              }}</small></button
            >
            <ul v-if="uploadEntries.length" class="upload-entries" aria-label="逐文件导入进度">
              <li v-for="entry in uploadEntries" :key="entry.requestId" :data-filename="entry.file.name">
                <div><strong>{{ entry.file.name }}</strong><small>{{ bytes(entry.file.size) }}</small></div>
                <span role="status" :class="{ 'danger-text': entry.validation || entry.error || entry.job?.error }">
                  {{ entry.validation || entry.error || entry.job?.error?.message || (entry.job ? states[entry.job.status] : entry.uploading ? "正在上传…" : "待上传") }}
                  <template v-if="entry.job && entry.job.status !== 'failed'"> · {{ number(entry.job.processed_packets) }} 包</template>
                  <template v-if="entry.job?.offline_analysis?.published">
                    · {{ offlineLevel[entry.job.offline_analysis.published] }}
                    <template v-if="entry.job.offline_analysis.reason"> · {{ offlineReason(entry.job.offline_analysis.reason) }}</template>
                  </template>
                </span>
                <button v-if="!entry.validation && (entry.error || entry.job?.status === 'failed')" type="button" class="text-button"
                  :aria-label="`重试 ${entry.file.name}`" :disabled="uploadBusy" @click="retryUpload(entry)">重试</button>
                <button v-if="entry.job?.status === 'completed' && entry.job.capture_id" type="button" class="text-button"
                  :aria-label="`查看 ${entry.file.name}`" :disabled="uploadBusy" @click="openImport(entry)">查看</button>
              </li>
            </ul>
            <label class="form-label"
              >来源标签<span>可选</span
              ><input
                v-model="sourceLabel"
                maxlength="120"
                placeholder="例如：服务器日常流量"
                :disabled="uploadBusy || !!uploadOptions" /></label
            ><label class="form-label"
              >本机 IP 或本地网段<span>可选</span
              ><input
                v-model="localIps"
                placeholder="例如 172.18.19.4、192.0.2.0/24、2001:db8::/64"
                :disabled="uploadBusy || !!uploadOptions"
            /></label>
            <p class="field-help">
              留空时方向记为未知。多个 IP 或 CIDR 用逗号或空格分隔。
            </p>
            <label class="form-label">分析模式
              <select v-model="offlineMode" :disabled="uploadBusy || !!uploadOptions">
                <option value="auto">自动降级分析</option>
                <option value="full">完整明细分析</option>
                <option value="summary">仅摘要分析</option>
              </select>
            </label>
            <p class="field-help" v-if="offlineMode === 'auto'">按容量保留逐包索引与会话、仅会话或聚合。</p>
            <p class="field-help" v-else-if="offlineMode === 'full'">申请完整逐包和会话明细。明细额度不足时保留聚合并显示原因。</p>
            <p class="field-help" v-else>保留流量趋势、协议和端点汇总，可按留存原包临时查包。</p>
            <label v-if="offlineMode !== 'summary'" class="form-label">
              <span><input v-model="reclaimMetadata" type="checkbox" :disabled="uploadBusy || !!uploadOptions" />
                允许为本次导入回收其他任务的历史明细（L2）</span>
            </label>
            <div v-if="uploadError" class="notice error" role="alert">
              {{ uploadError }}
            </div>
            <div class="retention-note">
              <Icon name="info" :size="16" /><span
                >原始文件保留
                {{ health?.limits.raw_retention_days || 7 }} 天，或在
                {{ bytes(health?.limits.raw_quota_bytes || 1073741824) }}
                配额不足时提前清理；汇总结果持续保留。</span
              >
            </div>
            <div class="modal-actions">
              <button
                type="button"
                class="button"
                :disabled="uploadBusy"
                @click="closeUpload"
              >
                关闭</button
              ><button
                type="submit"
                class="button primary"
                :disabled="!uploadReady.length || uploadBusy"
              >
                <span v-if="uploadBusy" class="spinner" /><Icon
                  v-else
                  name="upload"
                  :size="17"
                />{{ uploadBusy ? "正在上传…" : "开始导入" }}
              </button>
            </div>
          </form>
        </section>
      </div></Teleport
    >
    <CaptureRemoval
      v-if="removalTarget"
      :captures="removalTarget.captures"
      :batch="removalTarget.batch"
      :api-prefix="removalTarget.nodeId ? `/nodes/${removalTarget.nodeId}` : ''"
      :source-name="removalTarget.source"
      :mode="removalTarget.mode"
      @close="removalTarget = null"
      @removed="afterRemoval"
    />
    <AddressBookEditor v-if="addressEditor !== null" :address="addressEditor"
      :node-id="sourceNodeId" :node-name="sourceName" @close="addressEditor = null" @saved="addressSaved" />
  </div>
</template>
