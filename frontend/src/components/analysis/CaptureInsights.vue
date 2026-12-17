<script setup lang="ts">
import ParticipationNote from "./ParticipationNote.vue";
import { computed, onMounted, onUnmounted, reactive, ref, watch } from "vue";
import InsightChart from "./InsightChart.vue";
import Icon from "../common/AppIcon.vue";
import { intersectRanges } from "../../analysis-time";
import {
  bytes,
  number,
  query,
  querySignal,
  request,
  directions,
  type CaptureInsights,
  type InsightCount,
} from "../../api/index";
const props = withDefaults(
  defineProps<{
    captureId: string;
    apiPrefix?: string;
    sourceName: string;
    queryBase?: string;
    scopeRange?: { start: string; end: string };
    refreshTick?: number;
    rangeRevision?: number;
  }>(),
  { apiPrefix: "" },
);
watch(() => [props.refreshTick, props.rangeRevision], ([, revision], [, before]) => {
  if (revision !== before) void load(true);
  else if (props.queryBase && !pending) void load(true);
});
const data = ref<CaptureInsights | null>(null),
  busy = ref(false),
  error = ref("");
const metric = ref<"packets" | "bytes">("bytes"),
  topN = ref(10),
  chartType = ref<"pie" | "bar">("pie"),
  verticalScroll = ref(false);
const filters = reactive({
    ip: "",
    port: "",
    protocol: "",
    direction: "",
    start: "",
    end: "",
  }),
  applied = reactive({ ...filters });
let generation = 0,
  disposed = false,
  pending = false,
  controller: AbortController | undefined;
async function load(preserve = false) {
  const version = ++generation;
  controller?.abort();
  controller = new AbortController();
  pending = true;
  if (!preserve) {
    busy.value = true;
    error.value = "";
  }
  try {
    const time = intersectRanges(props.scopeRange, applied);
    if (time.start && time.end && time.start >= time.end) {
      data.value = null;
      throw new Error("筛选时间与趋势选区无交集。");
    }
    const result = await request<CaptureInsights>(
      `${props.apiPrefix}${props.queryBase || "/captures/" + props.captureId}/insights${query({ ...applied, ...time, metric: metric.value, top_n: topN.value })}`,
      {
        signal: querySignal(controller.signal),
      },
    );
    if (version === generation && !disposed) {
      data.value = result;
      error.value = "";
    }
  } catch (reason) {
    if (version === generation && !disposed)
      error.value = reason instanceof Error ? reason.message : "统计查询失败";
  } finally {
    if (version === generation && !disposed) {
      busy.value = false;
      pending = false;
    }
  }
}
function apply(reset = false) {
  if (reset)
    Object.assign(filters, {
      ip: "",
      port: "",
      protocol: "",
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
  void load();
}
function withRemainder(
  rows: InsightCount[],
  remainder: Omit<InsightCount, "name">,
): InsightCount[] {
  return remainder.packet_count
    ? [...rows, { name: "其余远端", ...remainder }]
    : rows;
}
const sections = computed(() =>
  data.value
    ? [
        {
          key: "protocol",
          title: "互斥协议分布",
          rows: data.value.distribution,
        },
        {
          key: "hosts",
          title: "远端主机 Top N",
          rows: withRemainder(
            data.value.remote_hosts,
            data.value.remote_hosts_remainder,
          ),
        },
        {
          key: "ports",
          title: "远端端口 Top N",
          rows: withRemainder(
            data.value.remote_ports,
            data.value.remote_ports_remainder,
          ),
        },
      ]
    : [],
);
function downloadCsv(kind: string, rows: InsightCount[]) {
  const names: Record<string, string> = {
    protocol: "互斥协议分布",
    hosts: "远端主机 Top N",
    ports: "远端端口 Top N",
    hierarchy: "协议层级统计（非互斥）",
  };
  const escape = (v: string | number) => {
    const text = String(v);
    return (
      '"' +
      (typeof v === "string" && /^[=+@\-\t\r]/.test(text)
        ? "'" + text
        : text
      ).replaceAll('"', '""') +
      '"'
    );
  };
  const csv = [
    [
      "来源",
      "批次",
      "统计",
      "筛选条件",
      "排行指标",
      "类别或端点",
      "包数",
      "原始帧字节数",
    ],
    ...rows.map((r) => [
      props.sourceName,
      props.captureId,
      names[kind] || kind,
      JSON.stringify(applied),
      metric.value === "packets" ? "包数" : "原始帧字节数",
      r.name,
      r.packet_count,
      r.byte_count,
    ]),
  ]
    .map((row) => row.map(escape).join(","))
    .join("\r\n");
  const url = URL.createObjectURL(
    new Blob(["\uFEFF" + csv], { type: "text/csv;charset=utf-8" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = `${props.captureId}-${kind}.csv`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
watch([metric, topN], () => void load());
onMounted(() => void load());
onUnmounted(() => {
  disposed = true;
  generation++;
  controller?.abort();
});
</script>
<template>
  <div class="insights-workspace">
    <ParticipationNote :evidence="data?.participation" />
    <section class="panel insights-controls">
      <div class="panel-header">
        <div>
          <h2>协议分布与远端排行</h2>
          <p>每个包只计入一个协议类别；字节统一使用原始帧长度。</p>
        </div>
        <button class="button small" :disabled="busy" @click="load()">
          <Icon name="refresh" :size="14" />刷新统计
        </button>
      </div>
      <div class="insight-options">
        <label
          >指标<select v-model="metric" aria-label="统计指标">
            <option value="bytes">原始帧字节数</option>
            <option value="packets">包数</option>
          </select></label
        ><label
          >图表<select v-model="chartType" aria-label="图表类型">
            <option value="pie">饼图</option>
            <option value="bar">柱状图</option>
          </select></label
        ><label
          >排行数量<select v-model.number="topN" aria-label="Top N 数量">
            <option v-for="n in [5, 10, 20, 50]" :key="n" :value="n">
              Top {{ n }}
            </option>
          </select></label
        ><label class="checkbox-label"
          ><input
            v-model="verticalScroll"
            type="checkbox"
            aria-label="图表纵向滚动"
          />纵向滚动</label
        >
      </div>
      <form class="insight-filters" @submit.prevent="apply()">
        <input
          v-model="filters.ip"
          placeholder="IP 地址"
          aria-label="统计筛选 IP"
        /><input
          v-model="filters.port"
          placeholder="端口"
          inputmode="numeric"
          aria-label="统计筛选端口"
        /><input
          v-model="filters.protocol"
          placeholder="解码协议，如 TCP / TLS"
          aria-label="统计筛选协议"
        /><select v-model="filters.direction" aria-label="统计筛选方向">
          <option value="">全部包方向</option>
          <option
            v-for="(name, value) in directions"
            :key="value"
            :value="value"
          >
            {{ name }}
          </option></select
        ><button class="button small" :disabled="busy" type="submit">
          筛选统计</button
        ><button class="text-button" type="button" @click="apply(true)">
          清空统计筛选
        </button>
        <div class="insight-time">
          <label
            >开始<input
              v-model="filters.start"
              type="datetime-local"
              step="1"
              aria-label="统计开始时间" /></label
          ><label
            >结束<input
              v-model="filters.end"
              type="datetime-local"
              step="1"
              aria-label="统计结束时间" /></label
          ><span>浏览器本地时区，结束不含</span>
        </div>
      </form>
      <p class="insight-help">
        放大后可拖动图表平移，也可使用方向按钮；柱状图支持
        Ctrl＋滚轮缩放和滑块平移。图例支持点击或键盘切换，PNG 导出完整图表。
      </p>
    </section>
    <div v-if="busy && !data" class="panel empty" role="status">
      <span class="spinner" />正在汇总当前批次…
    </div>
    <div v-else-if="error && !data" class="notice error" role="alert">
      {{ error }}<button class="text-button" @click="load()">重试统计</button>
    </div>
    <template v-else-if="data">
      <div v-if="error" class="notice error" role="alert">
        <span>{{ error }}；当前仍显示上次查询结果。</span>
        <button class="text-button" @click="load()">重试统计</button>
      </div>
      <div class="insight-summary" role="status">
        当前统计 {{ number(data.total_packet_count) }} 包 /
        {{ bytes(data.total_byte_count)
        }}<span v-if="data.filtered">
          · 已筛选，整批 {{ number(data.capture_total_packet_count) }} 包</span
        >
      </div>
      <div v-if="!data.total_packet_count" class="panel empty">
        没有符合筛选条件的数据包
      </div>
      <p class="insight-help">
        分类优先级：DNS → HTTP → QUIC → TLS → TCP → UDP → ICMP → ARP →
        其他／未知。非零“其余远端”补齐未进入 Top N 的已归属流量。
      </p>
      <p v-if="data.dimension_overflow && Object.values(data.dimension_overflow).some(item => item.packet_count)" class="insight-help">
        维度键达到保留上限，超出项计入「其他／其余」。排行使用已保留的键。
      </p>
      <p class="insight-help" v-if="!data.local_ips.length && !data.local_networks?.length">
        本批次未指定本机 IP 或本地网段，远端端点不可判定。协议分布包含全部报文。
      </p>
      <p class="insight-help" v-else>
        按本地地址 {{ [...data.local_ips, ...(data.local_networks || [])].join("、") }} 识别远端，{{
          number(data.unassigned_packet_count)
        }}
        包无法确定唯一远端，不列入远端排行。
      </p>
      <div class="insight-grid">
        <InsightChart
          v-for="section in sections"
          :key="section.key"
          :preserve-state="Boolean(queryBase)"
          :title="section.title"
          :context="`${sourceName} · 批次 ${captureId.slice(0, 8)}`"
          :rows="section.rows"
          :metric="metric"
          :type="chartType"
          :vertical-scroll="verticalScroll"
          :filename="`${captureId}-${section.key}`"
          @export-data="downloadCsv(section.key, section.rows)"
        />
      </div>
      <section class="panel hierarchy-panel">
        <div class="panel-header">
          <div>
            <h2>协议层级统计（非互斥）</h2>
            <p>同一包可经过多层协议。以下行不能相加作为批次总数。</p>
          </div>
          <button
            class="button small"
            @click="
              downloadCsv(
                'hierarchy',
                data.hierarchy.map((r) => ({ ...r, name: r.path })),
              )
            "
          >
            导出层级 CSV
          </button>
        </div>
        <div class="table-scroll hierarchy-scroll" tabindex="0">
          <table>
            <thead>
              <tr>
                <th>解码层级</th>
                <th class="numeric">包数</th>
                <th class="numeric">原始帧字节数</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="row in data.hierarchy" :key="row.path">
                <td>
                  <span
                    :style="{ paddingLeft: Math.min(row.depth, 8) * 14 + 'px' }"
                    :title="row.path"
                    >{{ row.name }}</span
                  >
                </td>
                <td class="numeric">{{ number(row.packet_count) }}</td>
                <td class="numeric">{{ number(row.byte_count) }} B</td>
              </tr>
            </tbody>
          </table>
          <div v-if="!data.hierarchy.length" class="empty">
            没有可用的协议层级
          </div>
        </div>
      </section>
    </template>
  </div>
</template>
