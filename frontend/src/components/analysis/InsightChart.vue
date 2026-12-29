<script setup lang="ts">
import { BarChart, PieChart } from "echarts/charts";
import {
  AriaComponent,
  DataZoomComponent,
  GridComponent,
  LegendComponent,
  TitleComponent,
  TooltipComponent,
} from "echarts/components";
import { LabelLayout } from "echarts/features";
import { CanvasRenderer } from "echarts/renderers";
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import { useTheme } from "@/composables/useTheme";
import type { InsightCount } from "@/types";
import { bytes, number } from "@/utils/format";
import * as echarts from "echarts/core";
import Icon from "../common/AppIcon.vue";
const theme = useTheme();
echarts.use([
  BarChart,
  PieChart,
  AriaComponent,
  DataZoomComponent,
  GridComponent,
  LegendComponent,
  TitleComponent,
  TooltipComponent,
  CanvasRenderer,
  LabelLayout,
]);
const props = defineProps<{
  title: string;
  context: string;
  emptyMessage?: string;
  rows: InsightCount[];
  metric: "packets" | "bytes";
  type: "pie" | "bar";
  verticalScroll: boolean;
  filename: string;
  preserveState?: boolean;
}>();
defineEmits<{ exportData: [] }>();
const plot = ref<HTMLElement | null>(null),
  compactPie = ref(false),
  disabled = ref<string[]>([]),
  zoom = ref(1),
  pan = ref({ x: 0, y: 0 });
let chart: echarts.ECharts | undefined,
  observer: ResizeObserver | undefined,
  disposed = false;
const colors = [
  "#187e63",
  "#55a47e",
  "#4c8eaa",
  "#9b82b5",
  "#d0a45c",
  "#759887",
  "#68899a",
  "#b48169",
  "#a0ada6",
  "#c0c9c4",
];
const labels: Record<string, string> = { OTHER: "其他", UNKNOWN: "未知" };
const label = (name: string) => labels[name] || name;
const column = computed(() =>
  props.metric === "packets" ? "packet_count" : "byte_count",
);
const total = computed(() =>
  props.rows.reduce((sum, row) => sum + row[column.value], 0),
);
const height = computed(() =>
  props.verticalScroll && props.type === "bar"
    ? Math.max(380, props.rows.length * 34 + 100)
    : 380,
);
function toggle(name: string) {
  disabled.value = disabled.value.includes(name)
    ? disabled.value.filter((n) => n !== name)
    : [...disabled.value, name];
}
function reset() {
  zoom.value = 1;
  pan.value = { x: 0, y: 0 };
  disabled.value = [];
  chart?.dispatchAction({ type: "dataZoom", start: 0, end: 100 });
}
async function render() {
  await nextTick();
  if (disposed || !plot.value) return;
  if (!total.value) {
    chart?.dispose();
    chart = undefined;
    return;
  }
  chart ||= echarts.init(plot.value, undefined, { renderer: "canvas" });
  const oldZoom = props.preserveState
    ? (
        chart.getOption()?.dataZoom as
          { start?: number; end?: number }[] | undefined
      )?.[0]
    : undefined;
  const names = props.rows.map((row) => label(row.name));
  const selected = Object.fromEntries(
    props.rows.map((row) => [
      label(row.name),
      !disabled.value.includes(row.name),
    ]),
  );
  const style = getComputedStyle(plot.value);
  const ink = style.getPropertyValue("--ink");
  const labelColor = style.getPropertyValue("--secondary");
  const shared = {
    darkMode: theme.value === "dark",
    textStyle: { color: labelColor },
    animation: false,
    color: colors,
    aria: {
      enabled: true,
      label: {
        description: `${props.title} ${props.type === "pie" ? "饼图" : "柱状图"}`,
      },
    },
    title: {
      text: props.title,
      subtext: props.context,
      left: 12,
      top: 8,
      textStyle: { fontSize: 13, color: ink },
      subtextStyle: { fontSize: 11, color: labelColor },
    },
    legend: { show: false, data: names, selected },
    tooltip: {
      trigger: props.type === "pie" ? "item" : "axis",
      renderMode: "richText",
      confine: true,
    },
  };
  if (props.type === "pie") {
    chart.setOption(
      {
        ...shared,
        series: [
          {
            type: "pie",
            radius: compactPie.value ? ["20%", "55%"] : ["22%", "66%"],
            center: ["50%", "57%"],
            avoidLabelOverlap: true,
            label: { formatter: compactPie.value ? "{d}%" : "{b}: {d}%", fontSize: 11, color: labelColor },
            labelLine: compactPie.value ? { length: 8, length2: 6 } : {},
            data: props.rows.map((row) => ({
              name: label(row.name),
              value: row[column.value],
              label: { show: row[column.value] > 0 },
              labelLine: { show: row[column.value] > 0 },
            })),
          },
        ],
      },
      { notMerge: true },
    );
  } else {
    chart.setOption(
      {
        ...shared,
        grid: {
          left: props.rows.some((row) => row.name.length > 16) ? 145 : 90,
          right: 40,
          top: 70,
          bottom: 32,
          containLabel: false,
        },
        xAxis: {
          type: "value",
          name: props.metric === "packets" ? "包" : "B",
          axisLabel: { fontSize: 10, color: labelColor },
          nameTextStyle: { color: labelColor },
          splitLine: { lineStyle: { color: style.getPropertyValue("--line") } },
        },
        yAxis: {
          type: "category",
          inverse: true,
          data: names,
          axisLabel: { fontSize: 10, color: labelColor, width: 130, overflow: "truncate" },
        },
        dataZoom: [
          {
            type: "inside",
            start: oldZoom?.start ?? 0,
            end: oldZoom?.end ?? 100,
            yAxisIndex: 0,
            zoomOnMouseWheel: "ctrl",
            moveOnMouseMove: true,
          },
          { type: "slider", yAxisIndex: 0, right: 5, width: 14 },
        ],
        series: props.rows.map((row, index) => ({
          name: label(row.name),
          type: "bar",
          barGap: "-100%",
          barWidth: "55%",
          data: props.rows.map((_, i) =>
            i === index ? row[column.value] : null,
          ),
          itemStyle: {
            color: colors[index % colors.length],
            borderRadius: [0, 4, 4, 0],
          },
        })),
      },
      { notMerge: true },
    );
  }
  chart.resize();
}
function download() {
  if (!chart) return;
  const a = document.createElement("a");
  a.download = props.filename + ".png";
  // Narrow charts rely on the HTML legend. Restore names in the standalone PNG.
  const expanded = props.type === "pie" && compactPie.value
    ? echarts.init(document.createElement("div"), undefined, { width: 1080, height: 480 })
    : undefined;
  try {
    if (expanded) {
      expanded.setOption(chart.getOption());
      expanded.setOption({ series: [{ label: { formatter: "{b}: {d}%" } }] });
    }
    a.href = (expanded || chart).getDataURL({
      type: "png",
      pixelRatio: 2,
      backgroundColor: theme.value === "dark" ? "#15253d" : "#ffffff",
    });
  } finally {
    expanded?.dispose();
  }
  a.click();
}
let drag: {
  id: number;
  x: number;
  y: number;
  left: number;
  top: number;
} | null = null;
function startPan(event: PointerEvent) {
  if (zoom.value === 1 || event.button !== 0) return;
  const element = event.currentTarget as HTMLElement;
  element.setPointerCapture(event.pointerId);
  drag = {
    id: event.pointerId,
    x: event.clientX,
    y: event.clientY,
    left: pan.value.x,
    top: pan.value.y,
  };
  event.preventDefault();
}
function movePan(event: PointerEvent) {
  if (drag && event.pointerId === drag.id)
    pan.value = {
      x: drag.left + event.clientX - drag.x,
      y: drag.top + event.clientY - drag.y,
    };
}
watch(
  () => [
    props.rows,
    props.type,
    props.metric,
    props.verticalScroll,
    theme.value,
    compactPie.value,
    disabled.value,
  ],
  () => void render(),
);
watch(
  () => props.rows,
  () => {
    if (props.preserveState) return;
    disabled.value = [];
    zoom.value = 1;
    pan.value = { x: 0, y: 0 };
  },
);
onMounted(() => {
  observer = new ResizeObserver(([entry]) => {
    if (!entry?.contentRect.width) return;
    compactPie.value = entry.contentRect.width < 520;
    chart?.resize();
  });
  if (plot.value) observer.observe(plot.value);
  void render();
});
onUnmounted(() => {
  disposed = true;
  observer?.disconnect();
  chart?.dispose();
});
</script>
<template>
  <section class="panel insight-chart">
    <div class="panel-header">
      <h2>{{ title }}</h2>
      <div class="inline-actions">
        <button
          class="button small"
          :aria-label="`导出${title} PNG`"
          :disabled="!total"
          @click="download"
        >
          <Icon name="download" :size="14" />PNG</button
        ><button
          class="button small"
          :aria-label="`导出${title} CSV`"
          :disabled="!rows.length"
          @click="$emit('exportData')"
        >
          CSV
        </button>
      </div>
    </div>
    <div v-if="total" class="chart-actions" aria-label="图表缩放和平移">
      <button
        class="button small"
        :disabled="zoom >= 3"
        :aria-label="`放大${title}`"
        @click="zoom = Math.min(3, zoom + 0.25)"
      >
        +</button
      ><button
        class="button small"
        :disabled="zoom <= 1"
        :aria-label="`缩小${title}`"
        @click="zoom = Math.max(1, zoom - 0.25)"
      >
        −</button
      ><span>{{ Math.round(zoom * 100) }}%</span
      ><button
        class="button small"
        :aria-label="`向左平移${title}`"
        @click="pan.x -= 40"
      >
        ←</button
      ><button
        class="button small"
        :aria-label="`向右平移${title}`"
        @click="pan.x += 40"
      >
        →</button
      ><button
        class="button small"
        :aria-label="`向上平移${title}`"
        @click="pan.y -= 40"
      >
        ↑</button
      ><button
        class="button small"
        :aria-label="`向下平移${title}`"
        @click="pan.y += 40"
      >
        ↓</button
      ><button class="text-button" :aria-label="`重置${title}`" @click="reset">
        重置
      </button>
    </div>
    <div
      v-show="total"
      class="chart-viewport"
      :class="{ vertical: verticalScroll }"
      @pointerdown="startPan"
      @pointermove="movePan"
      @pointerup="drag = null"
      @lostpointercapture="drag = null"
    >
      <div
        ref="plot"
        class="echart-canvas"
        role="img"
        :aria-label="`${title} ${type === 'pie' ? '饼图' : '柱状图'}`"
        :style="{
          height: height + 'px',
          transform: `translate(${pan.x}px,${pan.y}px) scale(${zoom})`,
        }"
      />
    </div>
    <div v-if="!total" class="empty">{{ emptyMessage || "当前范围内没有可绘制的数据" }}</div>
    <div v-if="rows.length" class="chart-legend" :aria-label="`${title}图例`">
      <button
        v-for="(row, index) in rows"
        :key="row.name"
        :aria-pressed="!disabled.includes(row.name)"
        :class="{ muted: disabled.includes(row.name) }"
        @click="toggle(row.name)"
      >
        <i :style="{ background: colors[index % colors.length] }" />{{
          label(row.name)
        }}
        <small>{{
          metric === "packets"
            ? number(row.packet_count) + " 包"
            : bytes(row.byte_count)
        }}</small>
      </button>
    </div>
    <details v-if="rows.length" class="insight-values">
      <summary>查看精确计数（含零值类别）</summary>
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>类别 / 端点</th>
              <th class="numeric">包数</th>
              <th class="numeric">原始帧字节数</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in rows" :key="row.name">
              <td>{{ label(row.name) }}</td>
              <td class="numeric">{{ number(row.packet_count) }}</td>
              <td class="numeric">{{ number(row.byte_count) }} B</td>
            </tr>
          </tbody>
        </table>
      </div>
    </details>
  </section>
</template>
