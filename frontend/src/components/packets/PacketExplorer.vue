<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, shallowRef, watch } from "vue";
import { analysisPath } from "@/api/analysis";
import { APIError, querySignal } from "@/api/client";
import { exportPackets } from "@/api/exports";
import { fetchPacketBytes, fetchPacketColors, fetchPacketDetail, fetchPackets, packetPath } from "@/api/packets";
import { checkedPage, nextSort, usePageSize, type Sort } from "@/composables/useTableQuery";
import type { Capture, PacketDetail, PacketSummary, Page, ProtocolNode } from "@/types";
import type { BatchResult } from "@/types/batch";
import type { PacketColorSettings } from "@/types/coloring";
import { intersectRanges } from "@/utils/analysis/time";
import { batchStates, csvField, packetSelectionLimit, saveArchive, saveFile } from "@/utils/files";
import { date, number } from "@/utils/format";
import { directions } from "@/utils/labels";
import { coloringLegend, emptyColorSettings, packetColorMatcher } from "@/utils/packets/coloring";
import {
  createFieldIndex,
  sameFieldPrecision,
  type ByteRange,
  type IndexedField,
  type InteractionSource,
} from "@/utils/packets/fields";
import ParticipationNote from "../analysis/ParticipationNote.vue";
import Icon from "../common/AppIcon.vue";
import ProtocolTree from "./ProtocolTree.vue";
import HexView from "./HexView.vue";
import ResizeHandle from "../common/ResizeHandle.vue";
import FieldTooltip from "./FieldTooltip.vue";
import PageControls from "../common/PageControls.vue";
import SortHeader from "../common/SortHeader.vue";
import IpLabel from "../analysis/IpLabel.vue";
import GeoIpProvenance from "../analysis/GeoIpProvenance.vue";
import PacketColorEditor from "./PacketColorEditor.vue";

const props = withDefaults(
  defineProps<{
    capture: Capture;
    flowId: number | null;
    apiPrefix?: string;
    queryBase?: string;
    scopeRange?: { start: string; end: string };
    refreshTick?: number;
    rangeRevision?: number;
    scopeIp?: string;
    scopeIpSide?: string;
    scopePort?: number | null;
  }>(),
  { apiPrefix: "" },
);
const emit = defineEmits<{ editIp: [ip: string] }>();
const filters = reactive({
  ip: "",
  port: "",
  protocol: "",
  flow_id: "",
  direction: "",
  start: "",
  end: "",
});
const applied = reactive({ ...filters });
const layout = reactive({
  listHeight: 340,
  treeHeight: 380,
  hexHeight: 302,
  split: 50,
});
try {
  const saved = JSON.parse(
    localStorage.getItem("monitor.packet.layout.v1") || "{}",
  );
  for (const name of [
    "listHeight",
    "treeHeight",
    "hexHeight",
    "split",
  ] as const) {
    const value = saved[name];
    if (typeof value === "number" && Number.isFinite(value))
      layout[name] = Math.max(
        name === "split" ? 30 : 240,
        Math.min(name === "split" ? 70 : 720, value),
      );
  }
} catch {
  /* Browser storage may be disabled. */
}
watch(layout, () => {
  try {
    localStorage.setItem("monitor.packet.layout.v1", JSON.stringify(layout));
  } catch {
    /* Session still works without persistence. */
  }
});
const replay = ref(false);
const offlineReplay = computed(() => !props.queryBase && props.capture.source_type === "import"
  && !!props.capture.offline_analysis && props.capture.packet_index_status !== "ready" && props.capture.raw_available);
function toggleReplay() {
  replay.value = !replay.value;
  resetSelection();
  resetExportSelection();
  void load();
}
const packets = ref<Page<PacketSummary>>({
  items: [],
  total: 0,
  limit: 20,
  offset: 0,
});
const colorPreference = "monitor.packet.colors.enabled";
const packetColorsEnabled = ref(true);
const colorSettings = ref(emptyColorSettings());
const colorEditorOpen = ref(false);
const colorSettingsBusy = ref(false);
const colorSettingsError = ref("");
let colorRequest = 0;
try {
  packetColorsEnabled.value = localStorage.getItem(colorPreference) !== "false";
} catch {
  /* Browser storage may be disabled. */
}
watch(packetColorsEnabled, (enabled) => {
  try { localStorage.setItem(colorPreference, String(enabled)); } catch { /* Session-only preference. */ }
});
const colorMatcher = computed(() => packetColorMatcher(colorSettings.value));
const colorLegend = computed(() => coloringLegend(colorSettings.value));
const packetKey = (packet: PacketSummary) => `${packet.capture_id}:${packet.packet_id}`;
const rowColors = computed(() => new Map(packetColorsEnabled.value
  ? packets.value.items.map((packet) => [packetKey(packet), colorMatcher.value(packet)]) : []));

async function loadColorSettings(open = false) {
  const current = ++colorRequest;
  colorSettingsBusy.value = open;
  colorSettingsError.value = "";
  try {
    const settings = await fetchPacketColors();
    if (current !== colorRequest || disposed) return;
    colorSettings.value = settings;
    if (open) colorEditorOpen.value = true;
  } catch (reason) {
    if (open && current === colorRequest && !disposed) colorSettingsError.value = message(reason);
  } finally {
    if (current === colorRequest) colorSettingsBusy.value = false;
  }
}
function saveColorSettings(settings: PacketColorSettings) {
  colorSettings.value = settings;
  colorEditorOpen.value = false;
}

const exportSelection = ref(new Map<string, PacketSummary>());
const packetExportBusy = ref(false);
const packetExportError = ref("");
const packetExportReport = ref<BatchResult[]>([]);
const checkedOnPage = computed(() => packets.value.items.filter((item) => exportSelection.value.has(packetKey(item))).length);
const fullPacketPage = computed(() => !!packets.value.items.length && checkedOnPage.value === packets.value.items.length);
const anyRetained = computed(() => [...exportSelection.value.values()].some((packet) => packet.raw_layer != null));
let packetExportVersion = 0;

function resetExportSelection() {
  packetExportVersion++;
  exportSelection.value.clear();
  packetExportReport.value = [];
  packetExportError.value = "";
  packetExportBusy.value = false;
}
function checkPackets(event: Event, items: PacketSummary[]) {
  const input = event.target as HTMLInputElement;
  packetExportError.value = "";
  if (input.checked && new Set([...exportSelection.value.keys(), ...items.map(packetKey)]).size > packetSelectionLimit) {
    input.checked = false;
    packetExportError.value = `最多选择 ${packetSelectionLimit} 条报文。请取消部分选择。`;
    return;
  }
  for (const item of items) {
    const key = packetKey(item);
    if (input.checked) exportSelection.value.set(key, item);
    else exportSelection.value.delete(key);
  }
}
function exportMetadata() {
  const columns = ["capture_id", "packet_id", "timestamp", "timestamp_epoch", "frame_length", "captured_length", "truncated",
    "capture_layer", "source", "source_port", "destination", "destination_port", "protocol", "direction"];
  const records = [...exportSelection.value.values()].map((packet) => [
    packet.capture_id, packet.packet_id, packet.timestamp, packet.timestamp_epoch, packet.frame_length, packet.captured_length,
    String(packet.captured_length < packet.frame_length), packet.raw_layer, packet.source_ip || packet.source, packet.source_port,
    packet.destination_ip || packet.destination, packet.destination_port, packet.protocol, packet.direction,
  ]);
  const csv = [columns.join(","), ...records.map((record) => record.map(csvField).join(","))].join("\r\n");
  saveFile(new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" }), "packet-metadata.csv");
}
async function exportPacketBytes() {
  if (!anyRetained.value || packetExportBusy.value) return;
  const current = packetExportVersion;
  const selection = [...exportSelection.value.values()].map(({ packet_id, capture_id }) => ({ packet_id, capture_id }));
  const root = analysisPath(props.apiPrefix, props.capture.capture_id, props.queryBase);
  packetExportBusy.value = true;
  packetExportError.value = "";
  packetExportReport.value = [];
  try {
    const result = await saveArchive(await exportPackets(root, selection), "selected-packets.zip");
    if (current === packetExportVersion) packetExportReport.value = result;
  } catch (reason) {
    if (current === packetExportVersion) packetExportError.value = message(reason);
  } finally {
    if (current === packetExportVersion) packetExportBusy.value = false;
  }
}
const size = usePageSize("packets", 20);
const sorting = ref<Sort | null>(null);
const selectionMessage = ref("");
const busy = ref(false),
  error = ref(""),
  unavailable = ref(false),
  indexing = ref(false);
const selected = ref<PacketSummary | null>(null),
  detail = ref<PacketDetail | null>(null);
const data = ref<Uint8Array | null>(null),
  selectedField = ref<ProtocolNode | null>(null);
const selectionRevision = ref(0);
const selectedByte = ref<number | null>(null);
const selectionSource = ref<InteractionSource>("tree");
const hoverEntry = shallowRef<IndexedField | null>(null),
  hoverByte = ref<number | null>(null),
  hoverSource = ref<InteractionSource | null>(null);
const hoverPoint = shallowRef({ x: 0, y: 0 });
const protocolScroll = ref<HTMLElement | null>(null);
const packetList = ref<HTMLElement | null>(null);
const fieldIndex = computed(() =>
  createFieldIndex(
    detail.value?.protocol_tree || [],
    detail.value?.captured_length || 0,
  ),
);
const fieldIds = computed(
  () =>
    new Map(fieldIndex.value.entries.map((entry) => [entry.node, entry.id])),
);
const expanded = computed(
  () =>
    new Set(
      selectedField.value
        ? fieldIndex.value.byNode.get(selectedField.value)?.ancestors || []
        : [],
    ),
);
const byteMatch = computed(() =>
  fieldIndex.value.match(selectedByte.value ?? -1),
);
const byteCandidates = computed(() => byteMatch.value.candidates);
const selectedRange = computed<ByteRange | null>(() =>
  selectedField.value
    ? fieldIndex.value.byNode.get(selectedField.value)?.range || null
    : selectedByte.value == null
      ? null
      : { start: selectedByte.value, end: selectedByte.value + 1 },
);
const previewRange = computed<ByteRange | null>(() =>
  hoverEntry.value
    ? hoverEntry.value.range
    : hoverByte.value == null
      ? null
      : { start: hoverByte.value, end: hoverByte.value + 1 },
);
const hoverPeers = computed(() => {
  const entry = hoverEntry.value;
  if (!entry?.range) return [];
  return fieldIndex.value
    .match(hoverByte.value ?? entry.range.start)
    .candidates.filter(
      (other) => other !== entry && sameFieldPrecision(other, entry),
    );
});
function clearHover(source?: InteractionSource) {
  if (source && source !== hoverSource.value) return;
  hoverEntry.value = null;
  hoverByte.value = null;
  hoverSource.value = null;
}
function previewByte(value: {
  offset: number;
  source: "hex" | "ascii";
  x: number;
  y: number;
}) {
  hoverEntry.value = fieldIndex.value.match(value.offset).preferred;
  hoverByte.value = value.offset;
  hoverSource.value = value.source;
  hoverPoint.value = { x: value.x, y: value.y };
}
function previewTree(event: PointerEvent) {
  const target = (event.target as Element).closest<HTMLElement>(
    "[data-field-id]",
  );
  const entry = target?.dataset.fieldId
    ? fieldIndex.value.byId.get(target.dataset.fieldId)
    : null;
  if (!entry) {
    clearHover("tree");
    return;
  }
  hoverEntry.value = entry;
  hoverByte.value = null;
  hoverSource.value = "tree";
  hoverPoint.value = { x: event.clientX, y: event.clientY };
}
let previewElements: HTMLElement[] = [];
watch(
  [hoverEntry, fieldIndex, selectedField],
  () => {
    for (const element of previewElements)
      element.classList.remove("field-preview", "field-preview-parent");
    previewElements = [];
    const entry = hoverEntry.value,
      root = protocolScroll.value;
    if (!entry || !root) return;
    const target = root.querySelector<HTMLElement>(
      `[data-field-id="${entry.id}"]`,
    );
    if (target) {
      target.classList.add("field-preview");
      previewElements.push(target);
    }
    for (const parent of entry.ancestors) {
      const id = fieldIndex.value.byNode.get(parent)?.id;
      const element = id
        ? root.querySelector<HTMLElement>(`[data-field-id="${id}"]`)
        : null;
      if (element) {
        element.classList.add("field-preview-parent");
        previewElements.push(element);
      }
    }
  },
  { flush: "post" },
);
function selectField(field: ProtocolNode, source: InteractionSource = "tree") {
  selectionSource.value = source;
  if (source === "tree") selectedByte.value = null;
  selectedField.value = field;
  selectionRevision.value++;
}
async function locateField(entry: IndexedField, source: InteractionSource) {
  const generation = detailVersion;
  selectField(entry.node, source);
  await nextTick();
  if (generation !== detailVersion || selectedField.value !== entry.node)
    return;
  const parent = protocolScroll.value;
  const target = parent?.querySelector<HTMLElement>(
    `[data-field-id="${entry.id}"]`,
  );
  if (parent && target) {
    for (
      let ancestor = target.parentElement;
      ancestor && ancestor !== parent;
      ancestor = ancestor.parentElement
    )
      if (ancestor instanceof HTMLDetailsElement) ancestor.open = true;
    const delta =
      target.getBoundingClientRect().top - parent.getBoundingClientRect().top;
    if (delta < 0 || delta + target.offsetHeight > parent.clientHeight)
      parent.scrollTop += delta - 30;
  }
}
function selectByte(value: { offset: number; source: "hex" | "ascii" }) {
  selectedByte.value = value.offset;
  selectionSource.value = value.source;
  const preferred = fieldIndex.value.match(value.offset).preferred;
  if (preferred) void locateField(preferred, value.source);
  else {
    selectedField.value = null;
    selectionRevision.value++;
  }
}
watch(fieldIndex, () => {
  if (selectedByte.value != null && selectionSource.value !== "tree")
    selectByte({ offset: selectedByte.value, source: selectionSource.value });
});
const detailBusy = ref(false),
  bytesBusy = ref(false),
  detailError = ref(""),
  bytesError = ref("");
const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
let version = 0,
  detailVersion = 0,
  disposed = false;
let retry: ReturnType<typeof setTimeout> | undefined;
let controller: AbortController | undefined;
let listController: AbortController | undefined;
let listPending = false;
const message = (reason: unknown) =>
  reason instanceof Error ? reason.message : "查询失败，请重试";
function endpoint(value: string, port: number | null) {
  return port == null
    ? value
    : `${value.includes(":") ? "[" + value + "]" : value}:${port}`;
}
function packetTime(packet: PacketSummary) {
  return (
    date(packet.timestamp, true) +
    "." +
    (packet.timestamp.split(".")[1]?.replace("Z", "") || "000000000")
  );
}
function resetSelection() {
  clearHover();
  controller?.abort();
  detailVersion++;
  selected.value = null;
  detail.value = null;
  data.value = null;
  selectedField.value = null;
  selectedByte.value = null;
  selectionSource.value = "tree";
}
async function readPacket<T>(
  read: () => Promise<T>,
  signal: AbortSignal,
): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    signal.throwIfAborted();
    try {
      return await read();
    } catch (reason) {
      if (
        !(reason instanceof APIError) ||
        reason.code !== "PACKET_QUERY_BUSY" ||
        attempt >= 4
      )
        throw reason;
      await new Promise<void>((resolve, reject) => {
        const abort = () => {
          clearTimeout(timer);
          signal.removeEventListener("abort", abort);
          reject(signal.reason);
        };
        const timer = setTimeout(
          () => {
            signal.removeEventListener("abort", abort);
            resolve();
          },
          250 * (attempt + 1),
        );
        signal.addEventListener("abort", abort, { once: true });
        if (signal.aborted) abort();
      });
    }
  }
}
async function choose(packet: PacketSummary) {
  selectionMessage.value = "";
  clearHover();
  controller?.abort();
  controller = new AbortController();
  const signal = AbortSignal.any([
    controller.signal,
    AbortSignal.timeout(45000),
  ]);
  const current = ++detailVersion;
  selected.value = packet;
  detail.value = null;
  data.value = null;
  selectedField.value = null;
  selectedByte.value = null;
  selectionSource.value = "tree";
  detailError.value = "";
  bytesError.value = "";
  detailBusy.value = true;
  bytesBusy.value = true;
  const path = packetPath(props.apiPrefix, packet);
  const replayPacket = replay.value;
  await Promise.allSettled([
    readPacket(() => fetchPacketDetail(path, replayPacket, signal), signal)
      .then((result) => {
        if (current === detailVersion) detail.value = result;
      })
      .catch((reason) => {
        if (current === detailVersion && !disposed)
          detailError.value = message(reason);
      })
      .finally(() => {
        if (current === detailVersion) detailBusy.value = false;
      }),
    readPacket(() => fetchPacketBytes(path, replayPacket, signal), signal)
      .then((result) => {
        if (current === detailVersion) data.value = result;
      })
      .catch((reason) => {
        if (current === detailVersion && !disposed)
          bytesError.value = message(reason);
      })
      .finally(() => {
        if (current === detailVersion) bytesBusy.value = false;
      }),
  ]);
}
async function load(offset = 0, preserve = false) {
  const current = ++version;
  listController?.abort();
  listController = new AbortController();
  const signal = querySignal(listController.signal);
  listPending = true;
  if (retry) clearTimeout(retry);
  if (!preserve) {
    busy.value = true;
    error.value = "";
    indexing.value = false;
    unavailable.value = false;
  }
  try {
    const time = intersectRanges(props.scopeRange, applied);
    if (replay.value && offlineReplay.value && (!time.start || !time.end) && props.capture.start_time) {
      time.start ||= props.capture.start_time;
      time.end ||= new Date(Date.parse(time.start) + 60_000).toISOString();
    }
    const sort = sorting.value;
    const result = time.start && time.end && time.start >= time.end
      ? { items: [], total: 0, limit: size.value, offset: 0 }
      : await checkedPage((pageOffset) => fetchPackets(
        analysisPath(props.apiPrefix, props.capture.capture_id, props.queryBase),
        { ...applied, ...time, replay: replay.value ? "true" : "",
          ip_side: applied.ip === props.scopeIp ? props.scopeIpSide : "",
          limit: size.value, offset: pageOffset, ...sort },
        signal,
      ), offset, sort);
    if (current !== version || disposed) return;
    error.value = "";
    indexing.value = false;
    unavailable.value = false;
    packets.value = result;
    for (const packet of result.items) {
      const key = packetKey(packet);
      if (exportSelection.value.has(key)) exportSelection.value.set(key, packet);
    }
    await nextTick();
    if (current !== version || disposed) return;
    if (packetList.value && !preserve) packetList.value.scrollTop = 0;
    if (
      !result.items.some(
        (packet) =>
          packet.packet_id === selected.value?.packet_id &&
          packet.capture_id === selected.value?.capture_id,
      )
    ) {
      const stamp = selected.value && Date.parse(selected.value.timestamp);
      if (stamp !== null && ((time.start && stamp < Date.parse(time.start)) ||
          (time.end && stamp >= Date.parse(time.end)))) {
        resetSelection();
        selectionMessage.value = "原选中报文已移出当前时间选区。";
      } else if (!preserve || !selected.value && !selectionMessage.value) {
        resetSelection();
        if (result.items[0]) void choose(result.items[0]);
      }
    }
    return true;
  } catch (reason) {
    if (current !== version || disposed) return;
    if (!preserve || replay.value || (reason instanceof APIError && reason.status === 410)) {
      resetSelection();
      packets.value = { items: [], total: 0, limit: size.value, offset: 0 };
    }
    if (
      reason instanceof APIError &&
      reason.code === "PACKET_INDEX_NOT_READY"
    ) {
      indexing.value = true;
      if (!preserve) retry = setTimeout(() => void load(offset), 1500);
    } else {
      unavailable.value =
        reason instanceof APIError && reason.code === "RAW_CAPTURE_EXPIRED";
      error.value = message(reason);
    }
  } finally {
    if (current === version) {
      busy.value = false;
      listPending = false;
    }
  }
}
async function sortPackets(key?: string) {
  const previous = sorting.value;
  sorting.value = key ? nextSort(previous, key) : null;
  const expected = sorting.value;
  if (!await load(0, true) && sorting.value === expected) sorting.value = previous;
}
async function apply(reset = false) {
  if (reset)
    Object.assign(filters, {
      ip: "",
      port: "",
      protocol: "",
      flow_id: "",
      direction: "",
      start: "",
      end: "",
    });
  if (
    filters.port &&
    (!/^\d+$/.test(filters.port) || Number(filters.port) > 65535)
  ) {
    error.value = "端口须为 0–65535 的整数";
    return;
  }
  if (
    filters.flow_id &&
    (!/^\d+$/.test(filters.flow_id) || Number(filters.flow_id) < 1)
  ) {
    error.value = "会话 ID 须为正整数";
    return;
  }
  if (filters.start && filters.end && filters.start >= filters.end) {
    error.value = "开始时间必须早于结束时间";
    return;
  }
  Object.assign(applied, filters, {
    ip: filters.ip.trim(),
    protocol: filters.protocol.trim(),
    start: filters.start ? new Date(filters.start).toISOString() : "",
    end: filters.end ? new Date(filters.end).toISOString() : "",
  });
  resetExportSelection();
  await load();
}
watch(
  () => [props.capture.capture_id, props.apiPrefix, props.flowId, props.scopeIp, props.scopePort, props.scopeIpSide] as const,
  ([captureId, prefix, value, ip, port, side], previous) => {
    if (
      previous &&
      captureId === previous[0] &&
      prefix === previous[1] &&
      value === previous[2] && ip === previous[3] && port === previous[4] && side === previous[5]
    )
      return;
    if (!previous || captureId !== previous[0] || prefix !== previous[1]) {
      version++;
      replay.value = false;
      resetSelection();
      packets.value = { items: [], total: 0, limit: size.value, offset: 0 };
      sorting.value = null;
      selectionMessage.value = "";
      Object.assign(filters, {
        ip: "",
        port: "",
        protocol: "",
        flow_id: "",
        direction: "",
        start: "",
        end: "",
      });
    }
    if (ip || previous?.[3]) filters.ip = ip || "";
    if (port != null || previous?.[4] != null) filters.port = port == null ? "" : String(port);
    filters.flow_id = value == null ? "" : String(value);
    void apply();
  },
  { immediate: true },
);
onMounted(() => void loadColorSettings());
onUnmounted(() => {
  disposed = true;
  version++;
  listController?.abort();
  resetSelection();
  resetExportSelection();
  if (retry) clearTimeout(retry);
});
watch(
  () => [props.refreshTick, props.rangeRevision],
  ([, revision], [, previous]) => {
    if (revision !== previous || replay.value) {
      if (replay.value) {
        replay.value = false;
        resetSelection();
        packets.value = { items: [], total: 0, limit: size.value, offset: 0 };
      }
      resetExportSelection();
      void load(0, true);
    }
    else if (!listPending) void load(packets.value.offset, true);
  },
);
</script>
<template>
  <ParticipationNote :evidence="packets.participation" :empty="packets.total === 0" />
    <section class="panel packets-panel" aria-labelledby="packets-title">
    <div class="panel-header">
      <div>
        <h2 id="packets-title">
          数据包浏览<span class="count-pill">{{ number(packets.total) }}</span>
        </h2>
        <p>协议名称由 TShark 实际识别</p>
      </div>
      <button v-if="sorting" type="button" class="text-button" @click="sortPackets()">默认顺序</button>
      <button
        class="button small"
        :disabled="busy"
        @click="load(packets.offset)"
      >
        <Icon name="refresh" :size="15" />刷新
      </button>
    </div>
    <div v-if="offlineReplay || (queryBase && (replay || (packets.coverage?.partial_metadata && packets.coverage.retention_version)))" class="notice warning">
      <button class="button small" :disabled="busy" @click="toggleReplay">
        {{ replay ? "返回常驻索引" : "从原包临时解析" }}
      </button>
      <span v-if="offlineReplay">可用时间筛选指定最多 5 分钟。未设时间时先读起始 60 秒。每次最多读取 256 MiB 原包并返回 25,000 包的临时索引。</span>
      <span v-else>最多 4 段、16 MiB、25,000 包。结果基于留存原包，截断会影响协议字段与上下文。</span>
    </div>
    <GeoIpProvenance :datasets="packets.geoip_status" />
    <form class="packet-filters" @submit.prevent="apply()">
      <input
        v-model="filters.ip"
        aria-label="包筛选 IP"
        placeholder="IP 地址"
      />
      <input
        v-model="filters.port"
        class="packet-short-input"
        aria-label="包筛选端口"
        placeholder="端口"
        inputmode="numeric"
      />
      <input
        v-model="filters.protocol"
        class="packet-protocol-input"
        aria-label="包筛选协议"
        placeholder="协议，如 TCP / TLS"
        list="packet-protocols"
      />
      <datalist id="packet-protocols">
        <option
          v-for="protocol in [
            'TCP',
            'UDP',
            'TLS',
            'HTTP',
            'DNS',
            'QUIC',
            'ARP',
            'ICMP',
            'ICMPV6',
          ]"
          :key="protocol"
          :value="protocol"
        />
      </datalist>
      <input
        v-model="filters.flow_id"
        class="packet-short-input"
        aria-label="包筛选会话 ID"
        placeholder="会话 ID"
        inputmode="numeric"
      />
      <select v-model="filters.direction" aria-label="包筛选方向">
        <option value="">全部包方向</option>
        <option
          v-for="(label, value) in directions"
          :key="value"
          :value="value"
        >
          {{ label }}
        </option>
      </select>
      <button type="submit" class="button small" :disabled="busy">
        <Icon name="filter" :size="15" />筛选数据包</button
      ><button type="button" class="text-button" @click="apply(true)">
        清空筛选
      </button>
      <div class="packet-time-range">
        <label
          >开始<input
            v-model="filters.start"
            type="datetime-local"
            step="1"
            aria-label="包开始时间" /></label
        ><span>至</span
        ><label
          >结束<input
            v-model="filters.end"
            type="datetime-local"
            step="1"
            aria-label="包结束时间（不含）" /></label
        ><span>{{ timezone }} · 结束时间不包含</span>
      </div>
    </form>
    <div class="batch-toolbar packet-color-toolbar">
      <label><input v-model="packetColorsEnabled" type="checkbox" /> 报文着色</label>
      <button type="button" class="button small" :disabled="colorSettingsBusy" @click="loadColorSettings(true)">编辑着色规则</button>
      <details v-if="packetColorsEnabled" class="packet-color-legend">
        <summary>着色图例</summary>
        <ul><li v-for="(rule, index) in colorLegend" :key="index">
          <i aria-hidden="true" :style="{ backgroundColor: rule.color }" />{{ rule.label }}
        </li></ul>
      </details>
    </div>
    <p v-if="colorSettingsError" class="notice error packet-error" role="alert">{{ colorSettingsError }}</p>
    <PacketColorEditor v-if="colorEditorOpen" :settings="colorSettings" :sample="selected"
      @close="colorEditorOpen = false" @saved="saveColorSettings" />
    <div v-if="exportSelection.size" class="batch-toolbar">
      <span>已选 {{ exportSelection.size }} / {{ packetSelectionLimit }} 包 · 跨页保留</span>
      <button type="button" class="button small" :disabled="!anyRetained || unavailable || packetExportBusy" @click="exportPacketBytes">
        {{ packetExportBusy ? "正在提取…" : "导出所选报文" }}
      </button>
      <button type="button" class="button small" @click="exportMetadata">导出元数据 CSV</button>
      <button type="button" class="text-button" :disabled="packetExportBusy" @click="resetExportSelection">取消选择</button>
      <span v-if="!anyRetained || unavailable">所选报文的原包不可用。</span>
    </div>
    <p v-if="packetExportError" class="notice error packet-error" role="alert">{{ packetExportError }}</p>
    <details v-if="packetExportReport.length" open class="batch-report" aria-label="报文导出结果">
      <summary>导出结果 · {{ packetExportReport.filter((item) => item.status === 'completed').length }} / {{ packetExportReport.length }} 条已提取</summary>
      <ul><li v-for="item in packetExportReport" :key="item.capture_id + ':' + item.packet_id">
        {{ item.capture_id.slice(0, 8) }} #{{ item.packet_id }} · {{ batchStates[item.status] }}<span v-if="item.message"> · {{ item.message }}</span>
      </li></ul>
    </details>
    <div v-if="indexing" class="packet-state" role="status">
      <span class="spinner" /><strong>正在为历史批次补建逐包索引</strong>
      <p>完成后自动加载，已有流与曲线仍可查询。</p>
    </div>
    <div v-else-if="unavailable" class="packet-state">
      <Icon name="file" :size="30" /><strong>原始抓包已不可用</strong>
      <p>{{ error }}</p>
    </div>
    <div v-else-if="error" class="notice error packet-error" role="alert">
      <span>{{ error }}</span><button class="text-button" @click="load()">
        重试
      </button>
    </div>
    <template v-if="!indexing && !unavailable && !error">
      <div
        class="table-scroll packet-list"
        :style="{
          height: layout.listHeight + 'px',
          minHeight: layout.listHeight + 'px',
        }"
        ref="packetList"
        tabindex="0"
        aria-label="数据包列表滚动区"
        :class="{ updating: busy }"
        :aria-busy="busy"
      >
        <table class="packet-table">
          <thead>
            <tr>
              <th class="batch-checkbox"><input type="checkbox" aria-label="选择当前页报文" :checked="fullPacketPage"
                :indeterminate="checkedOnPage > 0 && !fullPacketPage" :disabled="!packets.items.length || packetExportBusy"
                @change="checkPackets($event, packets.items)" /></th>
              <SortHeader :sort="sorting" :columns="[{ key:'packet_id', label:'包序号' }]" @sort="sortPackets" />
              <SortHeader :sort="sorting" :columns="[{ key:'timestamp', label:'采集时间' }]" @sort="sortPackets" />
              <SortHeader :sort="sorting" :columns="[{ key:'source_ip', label:'源地址' }, { key:'source_port', label:'源端口' }, { key:'destination_ip', label:'目的地址' }, { key:'destination_port', label:'目的端口' }]" @sort="sortPackets" />
              <SortHeader :sort="sorting" :columns="[{ key:'protocol', label:'协议' }]" @sort="sortPackets" />
              <SortHeader :sort="sorting" :columns="[{ key:'frame_length', label:'帧长 / 捕获' }]" @sort="sortPackets" />
              <th>信息</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="packet in packets.items"
              :key="packetKey(packet)"
              :data-color-rule="rowColors.get(packetKey(packet))?.label"
              :style="{ '--packet-row-color': rowColors.get(packetKey(packet))?.color }"
              :class="{
                selected:
                  selected?.packet_id === packet.packet_id &&
                  selected?.capture_id === packet.capture_id,
              }"
              @click="choose(packet)"
            >
              <td class="batch-checkbox" @click.stop><input type="checkbox"
                :aria-label="`选择报文 ${packet.packet_id}${queryBase ? ' · ' + packet.capture_id.slice(0, 8) : ''}`"
                :checked="exportSelection.has(packetKey(packet))" :disabled="packetExportBusy"
                @change="checkPackets($event, [packet])" /></td>
              <td>
                <button
                  class="text-button packet-number"
                  :aria-label="`查看数据包 ${packet.packet_id}`"
                  @click.stop="choose(packet)"
                >
                  {{ packet.packet_id }}
                </button>
                <small v-if="queryBase" :title="packet.capture_id">{{
                  packet.capture_id.slice(0, 8)
                }}</small>
              </td>
              <td class="packet-time">
                {{ packetTime(packet)
                }}<small
                  >{{ directions[packet.direction]
                  }}<template v-if="packet.flow_id">
                    · 会话 #{{ packet.flow_id }}</template
                  ></small
                >
              </td>
              <td class="packet-endpoints">
                <div v-if="packet.source_ip"><IpLabel :ip="packet.source_ip" :note="packet.address_notes?.[packet.source_ip]" :geo="packet.address_geo?.[packet.source_ip]"
                  @edit="emit('editIp', $event)" /><small v-if="packet.source_port !== null">:{{ packet.source_port }}</small></div>
                <div v-else>{{ endpoint(packet.source, packet.source_port) }}</div>
                <div v-if="packet.destination_ip"><IpLabel :ip="packet.destination_ip" :note="packet.address_notes?.[packet.destination_ip]" :geo="packet.address_geo?.[packet.destination_ip]"
                  @edit="emit('editIp', $event)" /><small v-if="packet.destination_port !== null">:{{ packet.destination_port }}</small></div>
                <small v-else>{{ endpoint(packet.destination, packet.destination_port) }}</small>
              </td>
              <td :title="rowColors.get(packetKey(packet))?.label">
                <span
                  class="protocol-badge"
                  :class="packet.transport_protocol?.toLowerCase()"
                  >{{ packet.protocol }}</span
                >
                <small v-if="rowColors.get(packetKey(packet)) && rowColors.get(packetKey(packet))?.label !== packet.protocol"
                  class="packet-color-reason">{{ rowColors.get(packetKey(packet))?.label }}</small>
              </td>
              <td class="numeric">
                {{ number(packet.frame_length) }} B<small
                  >{{ number(packet.captured_length) }} B</small
                >
              </td>
              <td class="packet-info" :title="packet.info">
                {{ packet.info }}
              </td>
            </tr>
          </tbody>
        </table>
        <div v-if="!packets.items.length" class="empty">
          {{ busy ? "正在查询数据包…" : "没有符合条件的数据包，请调整筛选。" }}
        </div>
      </div>
      <ResizeHandle
        axis="y"
        :value="layout.listHeight"
        :min="240"
        :max="720"
        label="调整数据包列表高度"
        @change="layout.listHeight = $event"
      />
      <div class="table-footer">
        <span
          >共 {{ number(packets.total) }} 个包<span v-if="packets.total">
            · {{ packets.offset + 1 }}–{{
              Math.min(packets.total, packets.offset + packets.limit)
            }}</span
          ></span
        >
        <PageControls label="数据包" :page="packets" :size="size" :busy="busy"
          @page="load($event)" @size="size = $event; load()" />
      </div>
    </template>
  </section>
  <p v-if="selectionMessage" class="notice" role="status">{{ selectionMessage }}</p>
  <section
    v-if="selected"
    class="panel packet-inspector"
    aria-labelledby="packet-detail-title"
    @pointerleave="clearHover()"
  >
    <div class="panel-header">
      <div>
        <h2 id="packet-detail-title">
          数据包 #{{ selected.packet_id
          }}<span class="protocol-badge">{{ selected.protocol }}</span>
        </h2>
        <p>
          原始帧长 {{ number(selected.frame_length) }} B · 实际捕获
          {{ number(selected.captured_length) }} B<template
            v-if="selected.frame_length > selected.captured_length"
          >
            · 抓包被截断，Hex 仅显示捕获部分</template
          >
        </p>
      </div>
      <button
        class="button small"
        :disabled="detailBusy || bytesBusy"
        @click="choose(selected)"
      >
        <Icon name="refresh" :size="15" />重新读取
      </button>
    </div>
    <div
      class="packet-inspector-grid"
      :style="{ '--protocol-width': layout.split + '%' }"
    >
      <div class="protocol-pane">
        <h3>协议字段<span>点击字段定位捕获字节</span></h3>
        <div
          class="protocol-content"
          :style="{ height: layout.treeHeight + 'px' }"
        >
          <div v-if="detailBusy" class="empty">
            <span class="spinner" /> 正在读取协议字段…
          </div>
          <div v-else-if="detailError" class="notice error" role="alert">
            {{ detailError }}
          </div>
          <div
            v-else-if="detail"
            ref="protocolScroll"
            class="protocol-scroll"
            style="height: 100%"
            tabindex="0"
            aria-label="协议树滚动区"
            @pointermove="previewTree"
            @pointerleave="clearHover('tree')"
          >
            <ProtocolTree
              :nodes="detail.protocol_tree"
              :selected="selectedField"
              :field-ids="fieldIds"
              :expanded="expanded"
              @select="selectField"
            />
          </div>
        </div>
        <ResizeHandle
          axis="y"
          :value="layout.treeHeight"
          :min="240"
          :max="720"
          label="调整协议树高度"
          @change="layout.treeHeight = $event"
        />
      </div>
      <ResizeHandle
        axis="x"
        :value="layout.split"
        :min="30"
        :max="70"
        percent
        label="调整协议与字节宽度"
        @change="layout.split = $event"
      />
      <div class="bytes-pane">
        <h3>捕获字节<span>16 字节 / 行</span></h3>
        <div
          class="bytes-content"
          :style="{ height: layout.hexHeight + 90 + 'px' }"
        >
          <div v-if="bytesBusy" class="empty">
            <span class="spinner" /> 正在读取捕获字节…
          </div>
          <div v-else-if="bytesError" class="notice error" role="alert">
            {{ bytesError }}
          </div>
          <HexView
            v-else-if="data"
            :data="data"
            :selected-range="selectedRange"
            :preview-range="previewRange"
            :selection-source="selectionSource"
            :selection-revision="selectionRevision"
            :scroll-height="layout.hexHeight"
            @select-byte="selectByte"
            @preview-byte="previewByte"
            @clear-preview="clearHover"
          />
        </div>
        <ResizeHandle
          axis="y"
          :value="layout.hexHeight"
          :min="240"
          :max="720"
          label="调整 Hex 视图高度"
          @change="layout.hexHeight = $event"
        />
      </div>
    </div>
    <div
      class="selected-field"
      role="status"
      :data-selection-source="selectionSource"
    >
      <span
        class="selection-kind"
        :class="{ unlocked: !selectedField && selectedByte == null }"
        >{{ !selectedField && selectedByte == null ? "未锁定" : "锁定" }} ·
        {{
          selectionSource === "tree"
            ? "协议树"
            : selectionSource === "hex"
              ? "Hex"
              : "ASCII"
        }}</span
      >
      <Icon name="info" :size="14" /><template v-if="selectedField"
        ><code>{{ selectedField.name || "字段" }}</code
        ><span v-if="selectedRange"
          >偏移 {{ selectedField.position }} · 长度
          {{ selectedField.length }} B</span
        ><span v-else>{{
          selectedField.byte_mapping.reason || "该字段没有可定位的捕获字节"
        }}</span>
        <span v-if="selectedField.byte_mapping.bit_positions.length"
          >位索引
          {{
            selectedField.byte_mapping.bit_positions.join("、")
          }}（从所选范围最高位 0 开始），高亮其所在字节</span
        ></template
      ><span v-else-if="selectedByte != null"
        >字节 {{ selectedByte }} 未匹配可靠字段，仅锁定该字节。</span
      ><span v-else
        >展开协议树查看字段；Hex / ASCII
        直接取自原始抓包，不补齐未捕获内容。</span
      >
    </div>
    <div class="byte-candidates" role="status">
      <template v-if="selectedByte != null">
        <strong
          >字节 {{ selectedByte }} 的字段候选（{{
            byteCandidates.length
          }}）</strong
        >
        <span v-if="!byteCandidates.length"
          >没有可靠的协议字段映射，可直接查看原始字节。</span
        >
        <div class="candidate-list">
          <button
            v-for="entry in byteCandidates"
            :key="entry.id"
            class="button small"
            :aria-pressed="selectedField === entry.node"
            :class="{ 'same-precision': byteMatch.peers.includes(entry) }"
            @click="locateField(entry, selectionSource)"
          >
            {{ entry.node.name || "协议字段" }} · 偏移
            {{ entry.range?.start }} / {{ entry.node.length }} B<span
              v-if="
                byteMatch.peers.length > 1 && byteMatch.peers.includes(entry)
              "
            >
              · 同等精度</span
            >
          </button>
        </div> </template
      ><template v-else
        ><strong>自动定位与悬停预览</strong
        ><span
          >点击 Hex / ASCII
          自动锁定最具体字段；悬停只预览，不翻页、不展开、不滚动。绿底为锁定，琥珀色为预览。</span
        ></template
      >
    </div>
    <FieldTooltip
      v-if="hoverSource"
      :entry="hoverEntry"
      :offset="hoverByte"
      :source="hoverSource"
      :point="hoverPoint"
      :peers="hoverPeers"
      :byte-value="data?.[hoverByte ?? -1]"
    />
  </section>
</template>
