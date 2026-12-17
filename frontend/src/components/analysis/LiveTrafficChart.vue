<script setup lang="ts">
import TrafficChart from "./TrafficChart.vue";
import type { TrafficPoint } from "../../api/index";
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
    <figcaption>
      已确认采集且完成解析的空闲时间桶补零；采集中、待解析、真实中断和统计过期的区间不连线。
    </figcaption>
    <p v-if="!points.length && waiting" class="muted">
      等待采集覆盖时间和闭合分段解析完成
    </p>
  </figure>
</template>
