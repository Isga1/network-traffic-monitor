<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { bytes, date, number, type TrafficPoint } from "../api";
const props = defineProps<{
  points: TrafficPoint[];
  metric: "bytes" | "packets";
  intervalSeconds?: number;
}>();
const unit = computed(() =>
  props.intervalSeconds === 60
    ? "min"
    : props.intervalSeconds === 3600
      ? "h"
      : "s",
);
const hovered = ref<number | null>(null);
const chartElement = ref<HTMLElement | null>(null);
const chartWidth = ref(1080);
const left = 52,
  top = 20,
  bottom = 200;
const right = computed(() => chartWidth.value - 20);
let observer: ResizeObserver | undefined;
onMounted(() => {
  observer = new ResizeObserver(([entry]) => {
    if (entry) chartWidth.value = Math.max(300, entry.contentRect.width);
  });
  if (chartElement.value) observer.observe(chartElement.value);
});
watch(chartElement, (element) => {
  observer?.disconnect();
  if (element) observer?.observe(element);
});
onUnmounted(() => observer?.disconnect());
const values = computed(() =>
  props.points.map((point) =>
    props.metric === "bytes" ? point.byte_count / 1024 : point.packet_count,
  ),
);
const maximum = computed(() => Math.max(1, ...values.value) * 1.15);
const x = (index: number) =>
  left + (index / Math.max(1, props.points.length - 1)) * (right.value - left);
const y = (value: number) => bottom - (value / maximum.value) * (bottom - top);
const line = computed(() =>
  values.value
    .map(
      (value, index) =>
        `${index ? "L" : "M"}${x(index).toFixed(2)},${y(value).toFixed(2)}`,
    )
    .join(" "),
);
const area = computed(
  () =>
    `${line.value} L${x(props.points.length - 1)},${bottom} L${left},${bottom} Z`,
);
const labels = computed(() => {
  const count = Math.min(chartWidth.value < 500 ? 4 : 6, props.points.length);
  return Array.from({ length: count }, (_, index) =>
    Math.round((index / Math.max(1, count - 1)) * (props.points.length - 1)),
  );
});
const active = computed(() =>
  hovered.value !== null ? props.points[hovered.value] : null,
);
function move(event: PointerEvent) {
  const rect = (event.currentTarget as SVGElement).getBoundingClientRect();
  const position =
    ((event.clientX - rect.left) / rect.width) * chartWidth.value;
  hovered.value = Math.max(
    0,
    Math.min(
      props.points.length - 1,
      Math.round(
        ((position - left) / (right.value - left)) * (props.points.length - 1),
      ),
    ),
  );
}
function keyboard(event: KeyboardEvent) {
  if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
    event.preventDefault();
    hovered.value = Math.max(
      0,
      Math.min(
        props.points.length - 1,
        (hovered.value ?? 0) + (event.key === "ArrowRight" ? 1 : -1),
      ),
    );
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
      role="img"
      :aria-label="`${props.intervalSeconds || 1} 秒粒度的${metric === 'bytes' ? '字节' : '包'}流量曲线，共 ${points.length} 桶，可用左右方向键查看`"
      tabindex="0"
      @pointermove="move"
      @pointerleave="hovered = null"
      @keydown="keyboard"
    >
      <defs>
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
          stroke="#e9eeec"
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
      <path :d="area" fill="url(#traffic-fill)" />
      <path
        :d="line"
        fill="none"
        stroke="#188665"
        stroke-width="2.2"
        stroke-linejoin="round"
      />
      <circle
        v-if="points.length === 1"
        :cx="left"
        :cy="y(values[0] || 0)"
        r="3"
        fill="#188665"
      />
      <text
        v-for="(index, i) in labels"
        :key="i"
        :x="x(index)"
        y="232"
        :text-anchor="
          i === 0 ? 'start' : i === labels.length - 1 ? 'end' : 'middle'
        "
        class="axis-label"
      >
        {{ date(points[index]!.bucket_start, true) }}
      </text>
      <g v-if="hovered !== null && active">
        <line
          :x1="x(hovered)"
          :x2="x(hovered)"
          :y1="top"
          :y2="bottom"
          stroke="#188665"
          stroke-dasharray="3 3"
        />
        <circle
          :cx="x(hovered)"
          :cy="y(values[hovered] || 0)"
          r="4"
          fill="white"
          stroke="#188665"
          stroke-width="2"
        />
      </g>
    </svg>
    <div v-if="active" class="chart-tooltip" aria-live="polite">
      <span>{{ date(active.bucket_start) }}</span><strong
        >{{ bytes(active.byte_count) }} / {{ unit }}</strong
      ><span>{{ number(active.packet_count) }} 包 / {{ unit }}</span>
    </div>
  </div>
  <div v-else class="empty chart-empty">当前时段没有已覆盖的数据</div>
</template>
