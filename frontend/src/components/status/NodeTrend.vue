<script setup lang="ts">
import { ChartNoAxesCombined } from "@lucide/vue";
import { computed, ref, shallowRef, watch } from "vue";
import { analysisPath, fetchTraffic } from "@/api/analysis";
import { APIError, querySignal } from "@/api/client";
import { monitorPath } from "@/api/monitor";
import { statusPrefix } from "@/composables/useNodeStatus";
import type { HistoryCapture, TrafficPage } from "@/types";
import { bytes, number } from "@/utils/format";
import TrafficChart from "@/components/analysis/TrafficChart.vue";

const props = defineProps<{ nodeId: string; capture: HistoryCapture }>();
const metric = ref<"bytes" | "packets">("bytes");
const points = shallowRef<TrafficPage>();
const loading = ref(false);
const error = ref("");
const monitoring = computed(() => props.capture.analysis_kind === "monitor");

async function readTraffic(signal: AbortSignal) {
  const capture = props.capture;
  const prefix = statusPrefix(props.nodeId);
  const id = encodeURIComponent(capture.capture_id);
  const root = monitoring.value ? monitorPath(prefix, id) : analysisPath(prefix, id);
  const duration = Date.parse(capture.end_time ?? "") - Date.parse(capture.start_time ?? "");
  const limit = 300;
  // The packet archive can outlive its fine-grained aggregates.
  for (const interval of [1, 60, 3600]) {
    if (!monitoring.value && interval < 3600 && duration >= limit * interval * 1000) continue;
    try {
      const page = await fetchTraffic(root, { limit, interval_seconds: interval }, { signal: querySignal(signal) });
      return { ...page, interval_seconds: interval };
    } catch (reason) {
      if (monitoring.value || !(reason instanceof APIError) || reason.status !== 410 || interval === 3600)
        throw reason;
    }
  }
}

watch(() => props.capture, async (capture, last, onCleanup) => {
  if (last && points.value && !error.value &&
      (!monitoring.value || (capture.data_version != null && capture.data_version === last.data_version))) return;
  const controller = new AbortController();
  onCleanup(() => controller.abort());
  loading.value = true;
  try {
    const page = await readTraffic(controller.signal);
    if (!controller.signal.aborted) {
      points.value = page;
      error.value = "";
    }
  } catch (reason) {
    if (!controller.signal.aborted) error.value = reason instanceof Error ? reason.message : "暂时无法读取流量";
  } finally {
    if (!controller.signal.aborted) loading.value = false;
  }
}, { immediate: true });
</script>

<template>
  <section class="detail-section glass-pane trend-section">
    <div class="detail-title">
      <h2><ChartNoAxesCombined :size="19" />流量趋势</h2>
      <div class="segmented">
        <button :class="{ active: metric === 'bytes' }" :aria-pressed="metric === 'bytes'" @click="metric = 'bytes'">字节</button>
        <button :class="{ active: metric === 'packets' }" :aria-pressed="metric === 'packets'" @click="metric = 'packets'">包数</button>
      </div>
    </div>
    <div class="trend-meta status-muted">
      <span>{{ capture.filename }}</span>
      <span>{{ monitoring ? "任务累计" : "批次总量" }} {{ bytes(capture.total_byte_count) }}</span>
      <span>{{ number(capture.total_packet_count) }} 包</span>
    </div>
    <p v-if="error" class="status-muted" role="status">{{ error }}</p>
    <TrafficChart v-else-if="points" :points="points.items" :interval-seconds="points.interval_seconds"
      :metric="metric" :respect-gaps="monitoring" />
    <p v-else-if="loading" class="status-muted" role="status">正在读取流量趋势…</p>
  </section>
</template>
