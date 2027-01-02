<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, shallowRef, useId, watch } from "vue";
import { adjacent, bucketEnd, trafficSeries } from "@/utils/analysis/traffic-series";
import type { Direction, TrafficPoint } from "@/types";
import type { AxisRange } from "@/types/analysis";
import { clickThreshold, trafficBrush, type BrushPart } from "@/utils/analysis/traffic-brush";
import { bytes, date, number } from "@/utils/format";
import RetentionBands from "./RetentionBands.vue";
const props = defineProps<{
  points: TrafficPoint[];
  direction?: Direction | null;
  offline?: boolean;
  metric: "bytes" | "packets";
  intervalSeconds?: number;
  respectGaps?: boolean;
  brush?: boolean;
  layers?: Record<string, [number, number][]>;
  truncated?: boolean;
  selection?: AxisRange | null;
}>();
const emit = defineEmits<{ selection: [range: AxisRange]; interacting: [active: boolean] }>();
const bars = ref(false);
const counter = computed(() => props.points[0]?.source === "interface_counters");
const unit = computed(() => props.metric === "bytes" ? "B" : "包");
const series = computed(() => trafficSeries(props.points, props.metric, props.direction));
const missingDirection = computed(() => props.direction && series.value[0]?.values.some(
  (v, i) => v == null && props.points[i]?.packet_count != null,
));
const hidden = ref<string[]>([]);
watch(() => series.value.map(s => s.key).join(), () => { hidden.value = []; });
const shown = computed(() => series.value.filter(s => !hidden.value.includes(s.key)));
function toggle(key: string) {
  if (hidden.value.includes(key)) hidden.value = hidden.value.filter(k => k !== key);
  else if (shown.value.length > 1) hidden.value.push(key);
}
const colors = { inbound: "var(--green)", outbound: "var(--outgoing)", unknown: "var(--muted)", total: "var(--green)" };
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
  const last = props.points.at(-1);
  return { start, end: last ? bucketEnd(last, grain.value) : start };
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
const maximum = computed(() => Math.max(1, ...shown.value.map(s =>
  s.values.reduce<number>((max, v) => v == null ? max : Math.max(max, v), 0),
)) * 1.15);
const stateLabels: Record<string, string> = {
  observed: "实测流量",
  zero: "已确认零流量",
  pending: "采集中／待解析",
  gap: "采集中断",
  expired: "统计已过期",
  unavailable: "覆盖时间不可确认",
  observed_partial: "实测部分值（覆盖未知）",
};
function stateLabel(state: string) {
  return props.direction && state === "zero" ? "无匹配包" : stateLabels[state];
}
const stateCounts = computed(() => {
  const counts: Record<string, number> = {};
  for (const p of props.points)
    if (p.state) counts[p.state] = (counts[p.state] || 0) + 1;
  return counts;
});
const buckets = computed(() => props.points.map((point, i) => {
  const start = positionOf(Date.parse(point.bucket_start));
  const end = positionOf(bucketEnd(point, grain.value));
  return { start, end, center: (start + end) / 2,
    linked: i > 0 && adjacent(props.points[i - 1]!, point, grain.value) };
}));
const x = (index: number) => buckets.value[index]!.center;
const y = (value: number) => bottom - (value / maximum.value) * (bottom - top);
const plots = computed(() => shown.value.map((s, slot) => {
  const path: string[] = [];
  const zeros: string[] = [];
  const isolated: { x: number; y: number }[] = [];
  s.values.forEach((value, i) => {
    if (value == null) return;
    const bucket = buckets.value[i]!;
    const height = y(value);
    if (bars.value) {
      const width = (bucket.end - bucket.start) * 0.9 / shown.value.length;
      const start = bucket.start + (bucket.end - bucket.start) * 0.05 + slot * width;
      if (value > 0) path.push(`M${start},${bottom}V${height}h${width * 0.94}V${bottom}Z`);
      else zeros.push(`M${start},${bottom}h${width * 0.94}`);
    } else {
      const linked = bucket.linked && s.values[i - 1] != null;
      path.push(`${linked ? "L" : "M"}${x(i).toFixed(2)},${height.toFixed(2)}`);
      if (!linked && !(buckets.value[i + 1]?.linked && s.values[i + 1] != null))
        isolated.push({ x: x(i), y: height });
    }
  });
  return { ...s, path: path.join(" "), zeros: zeros.join(" "), isolated };
}));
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
  const index = buckets.value.findIndex(b => b.start <= position && position < b.end);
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
    <div class="traffic-tools">
      <span class="chart-unit">{{ unit }} / {{ counter ? "采样区间" : "桶" }}</span>
      <button v-for="s in series" :key="s.key" type="button" class="series-key"
        :aria-pressed="!hidden.includes(s.key)" :disabled="shown.length === 1 && !hidden.includes(s.key)"
        @click="toggle(s.key)">
        <i :class="s.key" :style="{ borderColor: colors[s.key] }" />{{ s.label }}
      </button>
      <span v-if="series[0]?.key === 'total' && points.some(p => p.packet_count != null)">节点未提供分向统计</span>
      <span v-else-if="series[0]?.key === 'unknown' && !direction">无法判定入出方向</span>
      <span v-else-if="missingDirection">方向无法确认的桶留空</span>
      <span v-if="offline">离线文件 · 按记录统计</span>
      <div class="segmented">
        <button type="button" :aria-pressed="!bars" :class="{ active: !bars }" @click="bars = false">折线</button>
        <button type="button" :aria-pressed="bars" :class="{ active: bars }" @click="bars = true">柱状</button>
      </div>
    </div>
    <svg
      :viewBox="`0 0 ${chartWidth} 245`"
      :class="{ 'brush-chart': brush }"
      :data-drag="drag?.part"
      :role="brush ? 'group' : 'img'"
      :aria-label="`${props.intervalSeconds || 1} 秒粒度的${metric === 'bytes' ? '字节' : '包'}流量${bars ? '柱状图' : '曲线'}，每${counter ? '采样区间' : '桶'}总量，共 ${points.length} 桶，可用左右方向键查看`"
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
      </defs>
      <g v-for="tick in [0, 1, 2, 3, 4]" :key="tick">
        <line
          :x1="left"
          :x2="right"
          :y1="top + (tick / 4) * (bottom - top)"
          :y2="top + (tick / 4) * (bottom - top)"
          stroke="var(--line)"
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
              notation: "compact", maximumFractionDigits: 1,
            })
          }}
        </text>
      </g>
      <g :clip-path="`url(#${clipId})`">
        <g v-for="plot in plots" :key="plot.key" :data-series="plot.key">
          <path class="traffic-series" :d="plot.path" :fill="bars ? colors[plot.key] : 'none'"
            :stroke="bars ? 'none' : colors[plot.key]" stroke-width="2.4" stroke-linejoin="round"
            :stroke-dasharray="plot.key === 'outbound' ? '7 4' : plot.key === 'unknown' ? '2 3' : undefined" />
          <path v-if="plot.zeros" :d="plot.zeros" :stroke="colors[plot.key]" stroke-width="2" />
          <circle v-for="(dot, i) in plot.isolated" :key="i" class="observed-point"
            :cx="dot.x" :cy="dot.y" :r="plot.key === 'inbound' ? 4 : 2.5" :fill="colors[plot.key]" />
        </g>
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
          stroke="var(--green)"
          stroke-dasharray="3 3"
        />
        <template v-for="s in shown" :key="s.key">
          <circle v-if="!bars && s.values[hovered] != null" :cx="x(hovered)" :cy="y(s.values[hovered]!)"
            r="4" fill="var(--solid)" :stroke="colors[s.key]" stroke-width="2" />
        </template>
      </g>
    </svg>
    <RetentionBands v-if="brush && layers" :layers="layers" :axis="axis" :width="chartWidth"
      :left="left" :right="right" :truncated="truncated" />
    <p v-if="brush && Number.isFinite(selected.start)" class="brush-summary">
      <span>{{ boundaryLabel(selected.start) }} 至 {{ boundaryLabel(selected.end) }} · {{ number(selectedSeconds) }} 秒</span>
    </p>
    <div v-if="active" class="chart-tooltip" aria-live="polite">
      <span>{{ date(active.bucket_start) }}</span><span v-if="active.state">{{
        stateLabel(active.state)
      }}</span
      ><span v-if="active.source === 'interface_counters'">网卡计数<template v-if="active.duration_seconds != null"> · {{ active.duration_seconds.toFixed(2) }} 秒</template></span>
      <span v-else-if="active.capture_modes?.some(mode => mode !== 'detail')">
        {{ active.capture_modes.length > 1 ? "含摘要采集" : active.capture_modes[0] === "lite" ? "精简字段摘要" : "完整解析摘要" }}
      </span>
      <template v-if="hovered !== null && active.packet_count != null && active.byte_count != null">
        <strong v-for="s in series" :key="s.key" :style="{ color: colors[s.key] }">
          {{ s.label }} {{ s.values[hovered] == null ? "—" : number(s.values[hovered]) + " " + unit }}
        </strong>
        <span v-if="!direction">总计 {{ number(active.packet_count) }} 包 · {{ bytes(active.byte_count) }}</span>
      </template>
      <strong v-else>完整统计不可用</strong>
      <span
        v-if="
          active.packet_count === null && active.partial_packet_count != null && active.partial_packet_count > 0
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
        >{{ stateLabel(state) }} {{ count }} 桶</span
      >
    </div>
  </div>
  <div v-else class="empty chart-empty">当前时段没有已覆盖的数据</div>
</template>
<style scoped>
.traffic-chart { --outgoing: #b35316; }
[data-theme="dark"] .traffic-chart { --outgoing: #ffad66; }
.traffic-tools, .series-key {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 12px;
  color: var(--muted);
  font-size: 12px;
}
.traffic-tools .segmented { margin-left: auto; }
.traffic-tools .chart-unit { font-size: inherit; margin: 0; }
.series-key { gap: 5px; background: none; border: 0; padding: 5px 0; }
.series-key:disabled { opacity: 1; cursor: default; }
.series-key[aria-pressed="false"] { opacity: .55; text-decoration: line-through; }
.series-key i { width: 20px; border-top: 3px solid; }
.series-key .outbound { border-top-style: dashed; }
.series-key .unknown { border-top-style: dotted; }
.chart-tooltip { flex-wrap: wrap; top: 48px; max-width: 90%; }
.brush-chart {
  --cursor-color: var(--green, #167c61);
  --cursor-surface: #fff;
  --shade: rgb(63 86 93 / 17%);
  --rail: rgb(103 131 132 / 13%);
  --selected-rail: rgb(22 124 97 / 13%);
  user-select: none;
  touch-action: none;
}
[data-theme="dark"] .brush-chart {
  --cursor-surface: #132e28;
  --shade: rgb(104 128 148 / 28%);
  --rail: rgb(117 147 161 / 20%);
  --selected-rail: rgb(70 189 160 / 18%);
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
}
@media (prefers-reduced-motion: no-preference) {
  .traffic-series { transition: d 220ms ease-out; }
  .observed-point { transition: cx 220ms ease-out, cy 220ms ease-out; }
}
.traffic-states {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  color: var(--muted);
  font-size: 11px;
  margin: 10px 0;
}
.traffic-states [data-state="zero"] {
  color: var(--green);
}
.traffic-states [data-state="gap"],
.traffic-states [data-state="expired"] {
  color: var(--warning);
}
</style>
