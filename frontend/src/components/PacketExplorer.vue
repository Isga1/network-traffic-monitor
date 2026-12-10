<script setup lang="ts">
import { computed, nextTick, onUnmounted, reactive, ref, watch } from "vue";
import Icon from "./AppIcon.vue";
import ProtocolTree from "./ProtocolTree.vue";
import HexView from "./HexView.vue";
import ResizeHandle from "./ResizeHandle.vue";
import {
  APIError,
  request,
  requestBytes,
  query,
  number,
  date,
  directions,
  type Capture,
  type Page,
  type PacketSummary,
  type PacketDetail,
  type ProtocolNode,
} from "../api";

const props = withDefaults(
  defineProps<{
    capture: Capture;
    flowId: number | null;
    apiPrefix?: string;
  }>(),
  { apiPrefix: "" },
);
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
const packets = ref<Page<PacketSummary>>({
  items: [],
  total: 0,
  limit: 20,
  offset: 0,
});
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
const protocolScroll = ref<HTMLElement | null>(null);
const packetList = ref<HTMLElement | null>(null);
const byteCandidates = computed(() => {
  const hits: ProtocolNode[] = [];
  const offset = selectedByte.value;
  if (offset == null) return hits;
  function walk(nodes: ProtocolNode[]) {
    for (const node of nodes) {
      if (
        node.byte_mapping.available &&
        node.position != null &&
        node.length &&
        offset! >= node.position &&
        offset! < node.position + node.length
      )
        hits.push(node);
      walk(node.children);
    }
  }
  walk(detail.value?.protocol_tree || []);
  return hits.sort((a, b) => (a.length || 0) - (b.length || 0));
});
function selectField(field: ProtocolNode) {
  selectedField.value = field;
  selectionRevision.value++;
}
async function locateField(field: ProtocolNode) {
  selectField(field);
  await nextTick();
  const parent = protocolScroll.value;
  const target = parent?.querySelector<HTMLElement>(".selected");
  if (parent && target) {
    const delta =
      target.getBoundingClientRect().top - parent.getBoundingClientRect().top;
    if (delta < 0 || delta + target.offsetHeight > parent.clientHeight)
      parent.scrollTop += delta - 30;
  }
}
function selectByte(offset: number) {
  selectedByte.value = offset;
  if (byteCandidates.value.length === 1)
    void locateField(byteCandidates.value[0]!);
}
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
  controller?.abort();
  detailVersion++;
  selected.value = null;
  detail.value = null;
  data.value = null;
  selectedField.value = null;
  selectedByte.value = null;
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
  detailError.value = "";
  bytesError.value = "";
  detailBusy.value = true;
  bytesBusy.value = true;
  const path = `${props.apiPrefix}/captures/${props.capture.capture_id}/packets/${packet.packet_id}`;
  await Promise.allSettled([
    readPacket(() => request<PacketDetail>(path, { signal }), signal)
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
    readPacket(() => requestBytes(path + "/bytes", signal), signal)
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
async function load(offset = 0) {
  const current = ++version;
  if (retry) clearTimeout(retry);
  busy.value = true;
  error.value = "";
  indexing.value = false;
  unavailable.value = false;
  try {
    const result = await request<Page<PacketSummary>>(
      `${props.apiPrefix}/captures/${props.capture.capture_id}/packets${query({ ...applied, limit: 20, offset })}`,
    );
    if (current !== version || disposed) return;
    packets.value = result;
    await nextTick();
    if (packetList.value) packetList.value.scrollTop = 0;
    if (
      !result.items.some(
        (packet) => packet.packet_id === selected.value?.packet_id,
      )
    ) {
      resetSelection();
      if (result.items[0]) void choose(result.items[0]);
    }
  } catch (reason) {
    if (current !== version || disposed) return;
    resetSelection();
    packets.value = { items: [], total: 0, limit: 20, offset: 0 };
    if (
      reason instanceof APIError &&
      reason.code === "PACKET_INDEX_NOT_READY"
    ) {
      indexing.value = true;
      retry = setTimeout(() => {
        void load(offset);
      }, 1500);
    } else {
      unavailable.value =
        reason instanceof APIError && reason.code === "RAW_CAPTURE_EXPIRED";
      error.value = message(reason);
    }
  } finally {
    if (current === version) busy.value = false;
  }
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
  await load();
}
watch(
  () => props.flowId,
  (value) => {
    filters.flow_id = value == null ? "" : String(value);
    void apply();
  },
  { immediate: true },
);
onUnmounted(() => {
  disposed = true;
  version++;
  resetSelection();
  if (retry) clearTimeout(retry);
});
</script>
<template>
  <section class="panel packets-panel" aria-labelledby="packets-title">
    <div class="panel-header">
      <div>
        <h2 id="packets-title">
          数据包浏览<span class="count-pill">{{ number(packets.total) }}</span>
        </h2>
        <p>按文件中的帧序号排列 · 协议名称由 TShark 实际识别</p>
      </div>
      <button
        class="button small"
        :disabled="busy"
        @click="load(packets.offset)"
      >
        <Icon name="refresh" :size="15" />刷新
      </button>
    </div>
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
              <th>No.</th>
              <th>采集时间</th>
              <th>源 → 目的</th>
              <th>协议</th>
              <th class="numeric">帧长 / 捕获</th>
              <th>信息</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="packet in packets.items"
              :key="packet.packet_id"
              :class="{ selected: selected?.packet_id === packet.packet_id }"
              @click="choose(packet)"
            >
              <td>
                <button
                  class="text-button packet-number"
                  :aria-label="`查看数据包 ${packet.packet_id}`"
                  @click.stop="choose(packet)"
                >
                  {{ packet.packet_id }}
                </button>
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
                <div>{{ endpoint(packet.source, packet.source_port) }}</div>
                <small>{{
                  endpoint(packet.destination, packet.destination_port)
                }}</small>
              </td>
              <td>
                <span
                  class="protocol-badge"
                  :class="packet.transport_protocol?.toLowerCase()"
                  >{{ packet.protocol }}</span
                >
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
        <div class="pagination">
          <button
            :disabled="!packets.offset || busy"
            aria-label="首页数据包"
            @click="load(0)"
          >
            «
          </button>
          <button
            :disabled="!packets.offset || busy"
            aria-label="上一页数据包"
            @click="load(packets.offset - packets.limit)"
          >
            ‹</button
          ><span
            >{{ Math.floor(packets.offset / packets.limit) + 1 }} /
            {{ Math.max(1, Math.ceil(packets.total / packets.limit)) }}</span
          ><button
            :disabled="packets.offset + packets.limit >= packets.total || busy"
            aria-label="下一页数据包"
            @click="load(packets.offset + packets.limit)"
          >
            ›
          </button>
          <button
            :disabled="packets.offset + packets.limit >= packets.total || busy"
            aria-label="末页数据包"
            @click="
              load(
                Math.floor(Math.max(0, packets.total - 1) / packets.limit) *
                  packets.limit,
              )
            "
          >
            »
          </button>
        </div>
      </div>
    </template>
  </section>
  <section
    v-if="selected"
    class="panel packet-inspector"
    aria-labelledby="packet-detail-title"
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
          >
            <ProtocolTree
              :nodes="detail.protocol_tree"
              :selected="selectedField"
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
            :field="selectedField"
            :selection-revision="selectionRevision"
            :scroll-height="layout.hexHeight"
            @select-byte="selectByte"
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
    <div class="selected-field" role="status">
      <Icon name="info" :size="14" /><template v-if="selectedField"
        ><code>{{ selectedField.name || "字段" }}</code
        ><span
          v-if="
            selectedField.byte_mapping.available &&
            selectedField.position != null &&
            selectedField.length &&
            selectedField.position >= 0 &&
            selectedField.position < selected.captured_length
          "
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
      ><span v-else
        >展开协议树查看字段；Hex / ASCII
        直接取自原始抓包，不补齐未捕获内容。</span
      >
    </div>
    <div v-if="selectedByte != null" class="byte-candidates" role="status">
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
          v-for="(node, index) in byteCandidates"
          :key="index"
          class="button small"
          @click="locateField(node)"
        >
          {{ node.name || "协议字段" }} · 偏移 {{ node.position }} /
          {{ node.length }} B
        </button>
      </div>
    </div>
  </section>
</template>
