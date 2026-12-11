<script setup lang="ts">
import { computed } from "vue";
import type { TrafficPoint } from "../api";
const props = defineProps<{
  points: TrafficPoint[];
  interval: number;
  metric: "packets" | "bytes";
  waiting?: boolean;
}>();
const values = computed(() =>
  props.points.map((p) =>
    props.metric === "packets" ? p.packet_count : p.byte_count,
  ),
);
const max = computed(() => Math.max(1, ...values.value));
const first = computed(
  () => Date.parse(props.points[0]?.bucket_start || "") || 0,
);
const span = computed(() =>
  Math.max(
    props.interval * 1000,
    (Date.parse(props.points.at(-1)?.bucket_start || "") || 0) - first.value,
  ),
);
const x = (p: TrafficPoint) =>
  45 + ((Date.parse(p.bucket_start) - first.value) / span.value) * 950;
const y = (i: number) => 205 - ((values.value[i] || 0) / max.value) * 175;
const path = computed(() =>
  props.points
    .map(
      (p, i) =>
        `${i && Date.parse(p.bucket_start) - Date.parse(props.points[i - 1]!.bucket_start) <= props.interval * 1000 ? "L" : "M"}${x(p)},${y(i)}`,
    )
    .join(" "),
);
</script>
<template>
  <figure class="live-chart" aria-label="已解析闭合分段流量曲线">
    <svg
      v-if="points.length"
      viewBox="0 0 1040 245"
      role="img"
      aria-label="时间轴上的观测值，缺失区间断开"
    >
      <path d="M45,20 V205 H995" fill="none" stroke="#dfe5ef" />
      <path :d="path" fill="none" stroke="#5273e8" stroke-width="2.5" />
      <circle
        v-for="(point, i) in points"
        :key="point.bucket_start"
        :cx="x(point)"
        :cy="y(i)"
        r="3"
        fill="#5273e8"
      >
        <title>
          {{ point.bucket_start }} · {{ values[i] }}
          {{ metric === "bytes" ? "B" : "包" }}
        </title>
      </circle>
      <text x="40" y="18">{{ max }}</text>
      <text x="45" y="234">
        {{ new Date(points[0]!.bucket_start).toLocaleTimeString() }}
      </text>
      <text x="995" y="234" text-anchor="end">
        {{ new Date(points.at(-1)!.bucket_start).toLocaleTimeString() }}
      </text>
    </svg>
    <p v-else class="empty-state">
      {{ waiting ? "等待闭合分段解析完成" : "所选粒度没有保留的观测数据" }}
    </p>
    <figcaption>
      仅绘制已观测并解析的时间桶；无数据区间断开，不补为零。鼠标停留在点上查看精确值。
    </figcaption>
  </figure>
</template>
