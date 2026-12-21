<script setup lang="ts">
import RetentionBands from "./RetentionBands.vue";
import { computed, onMounted, onUnmounted, ref, shallowRef, useId, watch } from "vue";
import { bytes, date, number, type TrafficPoint } from "../../api/index";
import type { AxisRange } from "../../analysis-time";
import { clickThreshold, trafficBrush, type BrushPart } from "../../traffic-brush";
const props = defineProps<{
  points: TrafficPoint[];
  metric: "bytes" | "packets";
  intervalSeconds?: number;
  respectGaps?: boolean;
  brush?: boolean;
  layers?: Record<string, [number, number][]>;
  truncated?: boolean;
  selection?: AxisRange | null;
}>();
const emit = defineEmits<{ selection: [range: AxisRange]; interacting: [active: boolean] }>();
const unit = computed(() =>
  props.intervalSeconds === 60
    ? "min"
    : props.intervalSeconds === 3600
      ? "h"
      : props.intervalSeconds === 5 ? "5 s" : "s",
);
const hoveredBucket = ref<string | null>(null);
const hovered = computed(() => {
  if (!hoveredBucket.value) return null;
  const index = props.points.findIndex((point) => point.bucket_start === hoveredBucket.value);
  return index < 0 ? null : index;
});
const chartElement = ref<HTMLElement | null>(null);
const chartWidth = ref(1080);
const left = 52,
  top = 20,
  bottom = 200;
const right = computed(() => chartWidth.value - 20);
const clipId = useId();
const grain = computed(() => (props.intervalSeconds || 1) * 1000);
const axis = computed<AxisRange>(() => {
  const start = Date.parse(props.points[0]?.bucket_start || "");
  return { start, end: Date.parse(props.points.at(-1)?.bucket_start || "") + grain.value };
});
const plotWidth = computed(() => right.value - left);
const scale = computed(() => trafficBrush(axis.value, plotWidth.value));
const preview = ref<AxisRange>();
const selected = computed(() => preview.value ?? props.selection ?? axis.value);
const inAxis = (time: number) => Math.max(axis.value.start, Math.min(axis.value.end, time));
const clipRange = (range: AxisRange) => ({ start: inAxis(range.start), end: inAxis(range.end) });
const visible = computed(() => clipRange(selected.value));
const overlaps = computed(() => visible.value.start < visible.value.end);
const positionOf = (time: number) => left + (time - axis.value.start) /
  (axis.value.end - axis.value.start) * plotWidth.value;
const startX = computed(() => positionOf(visible.value.start));
const endX = computed(() => positionOf(visible.value.end));
const selectedSeconds = computed(() => (Math.round(selected.value.end) - Math.round(selected.value.start)) / 1000);
const boundaryFormat = new Intl.DateTimeFormat("zh-CN", {
  hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
});
function boundaryLabel(time: number) {
  const stamp = new Date(Math.round(time));
  return boundaryFormat.format(stamp) + (stamp.getMilliseconds() ? stamp.toISOString().slice(19, 23) : "");
}

type Drag = {
  id: number;
  part: BrushPart | "create";
  origin: number;
  onPlot: boolean;
  range: AxisRange;
  svg: SVGSVGElement;
};
const drag = shallowRef<Drag>();
let timer: ReturnType<typeof setTimeout> | undefined;
let interacting = false;

function coordinates(event: MouseEvent, svg: SVGSVGElement) {
  const rect = svg.getBoundingClientRect();
  return {
    x: (event.clientX - rect.left) * chartWidth.value / rect.width - left,
    y: (event.clientY - rect.top) * 245 / rect.height,
  };
}

function startInteraction() {
  if (timer) clearTimeout(timer);
  timer = undefined;
  hoveredBucket.value = null;
  if (!interacting) {
    interacting = true;
    emit("interacting", true);
  }
}

function cancelInteraction() {
  if (timer) clearTimeout(timer);
  timer = undefined;
  const gesture = drag.value;
  drag.value = undefined;
  if (gesture?.svg.hasPointerCapture(gesture.id)) gesture.svg.releasePointerCapture(gesture.id);
  preview.value = undefined;
  if (interacting) {
    interacting = false;
    emit("interacting", false);
  }
}

function schedule(range: AxisRange) {
  startInteraction();
  preview.value = range;
  timer = setTimeout(() => {
    const start = Math.round(range.start), end = Math.round(range.end);
    const current = props.selection ?? axis.value;
    if (start < end && (start !== current.start || end !== current.end)) {
      emit("selection", { start, end });
    }
    cancelInteraction();
  }, 170);
}

function begin(event: PointerEvent, part: Drag["part"]) {
  const svg = (event.currentTarget as SVGElement).ownerSVGElement;
  if (!svg || event.button !== 0 || !event.isPrimary || drag.value) return;
  const { x, y } = coordinates(event, svg);
  drag.value = {
    id: event.pointerId, part, origin: x, range: selected.value, svg,
    onPlot: y >= top && x >= 0 && x <= plotWidth.value,
  };
  svg.setPointerCapture(event.pointerId);
  startInteraction();
}

function dragRange(event: PointerEvent, gesture: Drag) {
  const x = coordinates(event, gesture.svg).x;
  const dx = x - gesture.origin;
  // A click near a boundary below the grip still belongs to the plot.
  if (gesture.part === "create" || (gesture.onPlot && event.type === "pointerup" && Math.abs(dx) < clickThreshold))
    return scale.value.create(gesture.origin, x);
  if (!dx) return gesture.range;
  return scale.value.adjust(clipRange(gesture.range), gesture.part, dx * scale.value.timePerPixel);
}

function finish(event: PointerEvent) {
  if (!drag.value || event.pointerId !== drag.value.id) return;
  if (event.type !== "pointerup") {
    cancelInteraction();
    return;
  }
  const range = dragRange(event, drag.value);
  drag.value = undefined;
  schedule(range);
}

function resetSelection(event: MouseEvent) {
  if (!props.brush || event.button !== 0) return;
  const { x, y } = coordinates(event, event.currentTarget as SVGSVGElement);
  if (x < 0 || x > plotWidth.value || y < top || y > bottom) return;
  event.preventDefault();
  schedule(axis.value);
}

function adjustKey(event: KeyboardEvent, part: BrushPart) {
  if (drag.value || !["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
  event.preventDefault();
  event.stopPropagation();
  const step = grain.value * (event.shiftKey ? 5 : 1);
  const delta = event.key === "Home" ? -Infinity : event.key === "End" ? Infinity
    : event.key === "ArrowLeft" ? -step : step;
  schedule(scale.value.adjust(visible.value, part, delta));
}

function wheel(event: WheelEvent) {
  if (!props.brush || !props.points.length) return;
  if (event.ctrlKey) event.preventDefault();
  const svg = event.currentTarget as SVGSVGElement;
  const { x, y } = coordinates(event, svg);
  if (x < 0 || x > plotWidth.value || y > bottom || !event.deltaY) return;
  event.preventDefault();
  if (drag.value) return;
  const unit = event.deltaMode === WheelEvent.DOM_DELTA_LINE ? 16
    : event.deltaMode === WheelEvent.DOM_DELTA_PAGE ? svg.clientHeight : 1;
  const range = overlaps.value ? visible.value : axis.value;
  const next = scale.value.zoom(range, x, event.deltaY * unit);
  if (next !== range || timer) schedule(next);
}

watch([() => axis.value.start, () => axis.value.end, () => props.selection?.start,
  () => props.selection?.end], cancelInteraction);
let observer: ResizeObserver | undefined;
onMounted(() => {
  observer = new ResizeObserver(([entry]) => {
    if (entry) chartWidth.value = Math.max(100, entry.contentRect.width);
  });
  if (chartElement.value) observer.observe(chartElement.value);
});
watch(chartElement, (element) => {
  observer?.disconnect();
  if (element) observer?.observe(element);
});
onUnmounted(() => {
  observer?.disconnect();
  cancelInteraction();
});
const values = computed(() =>
  props.points.map((point) =>
    point.packet_count === null || point.byte_count === null
      ? null
      : props.metric === "bytes"
        ? point.byte_count / 1024
        : point.packet_count,
  ),
);
const maximum = computed(
  () => Math.max(1, ...values.value.map((v) => v ?? 0)) * 1.15,
);
const stateLabels: Record<string, string> = {
  observed: "已解析流量",
  zero: "已确认零流量",
  pending: "采集中／待解析",
  gap: "采集中断",
  expired: "统计已过期",
  unavailable: "覆盖时间不可确认",
  observed_partial: "实测部分值（覆盖未知）",
};
const stateCounts = computed(() => {
  const counts: Record<string, number> = {};
  for (const p of props.points)
    if (p.state) counts[p.state] = (counts[p.state] || 0) + 1;
  return counts;
});
function connects(index: number) {
  return (
    index > 0 &&
    values.value[index] != null &&
    values.value[index - 1] != null &&
    props.points[index]?.connect_prev !== false &&
    (!props.respectGaps ||
      Date.parse(props.points[index]!.bucket_start) -
        Date.parse(props.points[index - 1]!.bucket_start) <=
        (props.intervalSeconds || 1) * 1000)
  );
}
const x = (index: number) => {
  if (props.brush) return positionOf(Date.parse(props.points[index]!.bucket_start));
  const ratio = props.respectGaps
    ? (Date.parse(props.points[index]?.bucket_start || "") -
        Date.parse(props.points[0]?.bucket_start || "")) /
      Math.max(
        1000,
        Date.parse(props.points.at(-1)?.bucket_start || "") -
          Date.parse(props.points[0]?.bucket_start || ""),
      )
    : index / Math.max(1, props.points.length - 1);
  return left + ratio * (right.value - left);
};
const y = (value: number) => bottom - (value / maximum.value) * (bottom - top);
const line = computed(() =>
  values.value
    .map((value, index) =>
      value === null
        ? ""
        : `${connects(index) ? "L" : "M"}${x(index).toFixed(2)},${y(value).toFixed(2)}`,
    )
    .join(" "),
);
const area = computed(
  () =>
    `${line.value} L${x(props.points.length - 1)},${bottom} L${left},${bottom} Z`,
);
const labels = computed(() => {
  const count = Math.min(chartWidth.value < 500 ? 4 : 6, props.points.length);
  return Array.from({ length: count }, (_, index) => {
    const i = Math.round((index / Math.max(1, count - 1)) * (props.points.length - 1));
    return { x: x(i), text: date(props.points[i]!.bucket_start, true) };
  });
});
const active = computed(() =>
  hovered.value !== null ? props.points[hovered.value] : null,
);
const isolated = computed(() =>
  props.points
    .map((_, i) => i)
    .filter((i) => {
      return values.value[i] !== null && !connects(i) && !connects(i + 1);
    }),
);
function move(event: PointerEvent) {
  if (drag.value) {
    if (drag.value.id === event.pointerId) preview.value = dragRange(event, drag.value);
    return;
  }
  if (interacting) return;
  if (props.brush && coordinates(event, event.currentTarget as SVGSVGElement).y < top) {
    hoveredBucket.value = null;
    return;
  }
  const rect = (event.currentTarget as SVGElement).getBoundingClientRect();
  const position =
    ((event.clientX - rect.left) / rect.width) * chartWidth.value;
  if (props.respectGaps || props.brush) {
    let closest = 0;
    props.points.forEach((_, i) => {
      if (Math.abs(x(i) - position) < Math.abs(x(closest) - position))
        closest = i;
    });
    hoveredBucket.value = props.points[closest]?.bucket_start ?? null;
    return;
  }
  const index = Math.max(
    0,
    Math.min(
      props.points.length - 1,
      Math.round(
        ((position - left) / (right.value - left)) * (props.points.length - 1),
      ),
    ),
  );
  hoveredBucket.value = props.points[index]?.bucket_start ?? null;
}
function keyboard(event: KeyboardEvent) {
  if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
    event.preventDefault();
    const index = Math.max(
      0,
      Math.min(
        props.points.length - 1,
        (hovered.value ?? 0) + (event.key === "ArrowRight" ? 1 : -1),
      ),
    );
    hoveredBucket.value = props.points[index]?.bucket_start ?? null;
  }
}
</script>
<template>
  <div v-if="points.length" ref="chartElement" class="traffic-chart">
    <div class="chart-unit">
      {{ metric === "bytes" ? "KiB / " + unit : "包 / " + unit }}
    </div>
    <svg
      :viewBox="`0 0 ${chartWidth} 245`"
      :class="{ 'brush-chart': brush }"
      :data-drag="drag?.part"
      :role="brush ? 'group' : 'img'"
      :aria-label="`${props.intervalSeconds || 1} 秒粒度的${metric === 'bytes' ? '字节' : '包'}流量曲线，共 ${points.length} 桶，可用左右方向键查看`"
      tabindex="0"
      @pointermove="move"
      @pointerleave="hoveredBucket = null"
      @pointerup="finish"
      @pointercancel="finish"
      @lostpointercapture="finish"
      @dblclick="resetSelection"
      @wheel="wheel"
      @keydown.esc="cancelInteraction"
      @keydown="keyboard"
    >
      <defs>
        <clipPath :id="clipId"><rect :x="left" :y="top" :width="right - left" :height="bottom-top" /></clipPath>
        <linearGradient id="traffic-fill" x1="0" x2="0" y1="0" y2="1">
          <stop offset="0%" stop-color="#1d9474" stop-opacity=".2" />
          <stop offset="100%" stop-color="#1d9474" stop-opacity=".015" />
        </linearGradient>
      </defs>
      <g v-for="tick in [0, 1, 2, 3, 4]" :key="tick">
        <line
          :x1="left"
          :x2="right"
          :y1="top + (tick / 4) * (bottom - top)"
          :y2="top + (tick / 4) * (bottom - top)"
          class="chart-grid-line"
          stroke-dasharray="4 5"
        />
        <text
          :x="left - 13"
          :y="top + (tick / 4) * (bottom - top) + 4"
          text-anchor="end"
          class="axis-label"
        >
          {{
            (maximum * (1 - tick / 4)).toLocaleString("zh-CN", {
              maximumFractionDigits: 1,
            })
          }}
        </text>
      </g>
      <g :clip-path="`url(#${clipId})`">
      <path v-if="!respectGaps" :d="area" fill="url(#traffic-fill)" />
      <path
        class="traffic-series"
        :d="line"
        fill="none"
        stroke="#188665"
        stroke-width="2.2"
        stroke-linejoin="round"
      />
      <circle
        v-for="index in isolated"
        :key="points[index]!.bucket_start"
        class="observed-point"
        :cx="x(index)"
        :cy="y(values[index] || 0)"
        r="3"
        fill="#188665"
      />
      </g>
      <g v-if="brush" class="time-brush">
        <rect class="brush-shade" :x="left" :y="top" :width="startX - left" :height="bottom - top" />
        <rect class="brush-shade" :x="endX" :y="top" :width="right - endX" :height="bottom - top" />
        <rect class="brush-plot" :x="left" :y="top" :width="plotWidth" :height="bottom - top"
          @pointerdown="begin($event, 'create')" />
        <g class="brush-rail" :tabindex="overlaps ? 0 : -1" role="slider" aria-label="平移时间选区"
          :aria-valuemin="axis.start / 1000" :aria-valuemax="(axis.end - (visible.end - visible.start)) / 1000"
          :aria-valuenow="visible.start / 1000" :aria-disabled="!overlaps"
          :aria-valuetext="overlaps ? boundaryLabel(visible.start) + ' 至 ' + boundaryLabel(visible.end) : '选区在视窗外'"
          @pointerdown="overlaps && begin($event, 'move')" @keydown="overlaps && adjustKey($event, 'move')">
          <rect class="brush-track" :x="left" y="1" :width="plotWidth" :height="top - 1" rx="2" />
          <rect class="brush-selection" :x="startX" y="1" :width="endX - startX" :height="top - 1" rx="2" />
          <path v-if="endX - startX > 40" class="brush-dots" :transform="`translate(${(startX + endX) / 2} 10)`"
            d="M-5 0h.1 M0 0h.1 M5 0h.1" />
        </g>
        <template v-if="overlaps">
          <g v-for="edge in (['start', 'end'] as const)" :key="edge" role="slider" tabindex="0"
            :aria-label="edge === 'start' ? '时间选区起点' : '时间选区终点'"
            :aria-valuemin="(edge === 'start' ? axis.start : Math.min(visible.end, visible.start + scale.minimum)) / 1000"
            :aria-valuemax="(edge === 'end' ? axis.end : Math.max(visible.start, visible.end - scale.minimum)) / 1000"
            :aria-valuenow="visible[edge] / 1000" :aria-valuetext="boundaryLabel(visible[edge])"
            class="brush-edge" :transform="`translate(${edge === 'start' ? startX : endX} 0)`"
            @pointerdown="begin($event, edge)" @keydown="adjustKey($event, edge)">
            <rect x="-6" y="0" width="12" :height="bottom" fill="transparent" />
            <line :y1="top - 2" :y2="bottom" />
            <rect class="brush-handle" x="-5" y="2" width="10" height="16" rx="2" />
            <path class="brush-grip" d="M-1.6 6v8 M1.6 6v8" />
          </g>
        </template>
      </g>
      <text
        v-for="(label, i) in labels"
        :key="i"
        :x="label.x"
        y="232"
        :text-anchor="
          i === 0 ? 'start' : i === labels.length - 1 ? 'end' : 'middle'
        "
        class="axis-label"
      >
        {{ label.text }}
      </text>
      <g v-if="hovered !== null && active" pointer-events="none">
        <line
          :x1="x(hovered)"
          :x2="x(hovered)"
          :y1="top"
          :y2="bottom"
          stroke="#188665"
          stroke-dasharray="3 3"
        />
        <circle
          v-if="values[hovered] != null"
          :cx="x(hovered)"
          :cy="y(values[hovered] || 0)"
          r="4"
          class="hover-marker"
          stroke="#188665"
          stroke-width="2"
        />
      </g>
    </svg>
    <RetentionBands v-if="brush && layers" :layers="layers" :axis="axis" :width="chartWidth"
      :left="left" :right="right" :truncated="truncated" />
    <p v-if="brush && Number.isFinite(selected.start)" class="brush-summary">
      <span>{{ boundaryLabel(selected.start) }} 至 {{ boundaryLabel(selected.end) }} · {{ number(selectedSeconds) }} 秒</span>
      <span class="muted">单击或拖动框选 · 滚轮缩放选区 · 拖动顶栏平移 · 双击全选</span>
    </p>
    <div v-if="active" class="chart-tooltip" aria-live="polite">
      <span>{{ date(active.bucket_start) }}</span><span v-if="active.state">{{
        stateLabels[active.state]
      }}</span
      ><span v-if="active.source === 'interface_counters'">网卡计数 · {{ active.duration_seconds?.toFixed(1) }} 秒</span>
      <span v-else-if="active.capture_modes?.some(mode => mode !== 'detail')">
        {{ active.capture_modes.length > 1 ? "含摘要采集" : active.capture_modes[0] === "lite" ? "精简字段摘要" : "完整解析摘要" }}
      </span><template
        v-if="active.packet_count !== null && active.byte_count !== null"
        ><strong>{{ bytes(active.byte_count) }} / {{ active.source ? "采样区间" : unit }}</strong
        ><span
          >{{ number(active.packet_count) }} 包 / {{ active.source ? "采样区间" : unit }}</span
        ></template
      ><strong v-else>完整统计不可用</strong>
      <span
        v-if="
          active.packet_count === null && active.partial_packet_count != null
        "
        >已解析部分 {{ number(active.partial_packet_count) }} 包</span
      >
    </div>
    <div
      v-if="respectGaps && Object.keys(stateCounts).length"
      class="traffic-states"
      aria-label="时间桶状态"
    >
      <span
        v-for="(count, state) in stateCounts"
        :key="state"
        :data-state="state"
        >{{ stateLabels[state] }} {{ count }} 桶</span
      >
    </div>
  </div>
  <div v-else class="empty chart-empty">当前时段没有已覆盖的数据</div>
</template>
<style scoped>
.brush-chart {
  --cursor-color: var(--green, #167c61);
  --cursor-surface: #fff;
  --grid-stroke: rgba(148, 163, 184, 0.28);
  --shade: rgb(63 86 93 / 17%);
  --rail: rgb(103 131 132 / 13%);
  --selected-rail: rgb(22 124 97 / 13%);
  user-select: none;
  touch-action: none;
}
:global(.dark) .brush-chart {
  --cursor-color: #34d399;
  --cursor-surface: #0f172a;
  --grid-stroke: rgba(255, 255, 255, 0.12);
  --shade: rgb(104 128 148 / 28%);
  --rail: rgb(117 147 161 / 20%);
  --selected-rail: rgb(70 189 160 / 18%);
}
.chart-grid-line {
  stroke: var(--grid-stroke);
}
.hover-marker {
  fill: var(--cursor-surface);
}
:global(.dark) .axis-label {
  fill: #94a3b8;
}
.brush-chart:focus,
.brush-rail:focus,
.brush-edge:focus {
  outline: none;
}
.brush-chart[data-drag="create"] { cursor: crosshair; }
.brush-chart[data-drag="move"] { cursor: grabbing; }
.brush-chart:is([data-drag="start"], [data-drag="end"]) { cursor: ew-resize; }
.brush-plot { fill: transparent; cursor: crosshair; }
.brush-shade { fill: var(--shade); pointer-events: none; }
.brush-rail { cursor: grab; }
.brush-rail:active { cursor: grabbing; }
.brush-track { fill: var(--rail); }
.brush-selection { fill: var(--selected-rail); }
.brush-dots {
  stroke: var(--cursor-color);
  stroke-width: 2.4;
  stroke-linecap: round;
  opacity: .7;
}
.brush-edge { cursor: ew-resize; }
.brush-edge line { stroke: var(--cursor-color); stroke-width: 1; }
.brush-handle {
  fill: var(--cursor-surface);
  stroke: var(--cursor-color);
  stroke-width: 1.2;
}
.brush-grip { fill: none; stroke: var(--cursor-color); stroke-width: 1.2; }
.brush-edge:is(:hover, :focus-visible, :active) .brush-handle { fill: var(--cursor-color); }
.brush-edge:is(:hover, :focus-visible, :active) .brush-grip { stroke: var(--cursor-surface); }
.brush-edge:focus-visible .brush-handle { stroke-width: 2; filter: drop-shadow(0 0 2px var(--cursor-color)); }
.brush-chart:focus-visible .brush-track,
.brush-rail:focus-visible .brush-selection {
  stroke: var(--cursor-color);
  stroke-dasharray: 3 2;
}
.brush-chart ~ .chart-tooltip { top: 42px; }
.brush-summary {
  font-size: 12px;
  font-variant-numeric: tabular-nums;
  display: flex;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 6px;
}
@media (prefers-reduced-motion: no-preference) {
  .traffic-series { transition: d 220ms ease-out; }
  .observed-point { transition: cx 220ms ease-out, cy 220ms ease-out; }
}
.traffic-states {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  color: #6c7c74;
  font-size: 11px;
  margin: 10px 0;
}
.traffic-states [data-state="zero"] {
  color: #187e63;
}
.traffic-states [data-state="gap"],
.traffic-states [data-state="expired"] {
  color: #a96732;
}
</style>
