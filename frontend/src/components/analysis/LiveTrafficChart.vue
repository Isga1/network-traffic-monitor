<script setup lang="ts">
import type { TrafficPoint } from "@/types";
import TrafficChart from "./TrafficChart.vue";
defineProps<{
  points: TrafficPoint[];
  interval: number;
  metric: "packets" | "bytes";
  waiting?: boolean;
}>();
</script>
<template>
  <figure class="live-chart" aria-label="已解析闭合分段流量曲线">
    <TrafficChart
      :points="points"
      :metric="metric"
      :interval-seconds="interval"
      respect-gaps
    />
    <p v-if="!points.length && waiting" class="muted">
      等待采集覆盖时间和闭合分段解析完成
    </p>
  </figure>
</template>
