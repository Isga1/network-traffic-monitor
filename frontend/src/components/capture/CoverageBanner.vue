<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from "vue";
import { fetchCoverage } from "@/api/analysis";
import { querySignal } from "@/api/client";
import type { AnalysisCoverage } from "@/types";
import { date } from "@/utils/format";

const props = defineProps<{ coverage: AnalysisCoverage; detailPath?: string }>();
const expanded = ref(false), detail = ref<AnalysisCoverage>(), problem = ref("");
const visible = computed(() => detail.value || props.coverage);
const gaps = computed(() => props.coverage.gap_count ?? props.coverage.gaps.length);
let controller: AbortController | undefined;

watch([expanded, () => props.detailPath, () => props.coverage.retention_version, gaps], async ([open, path]) => {
  controller?.abort();
  detail.value = undefined;
  problem.value = "";
  if (!open || !path || props.coverage.detail_included !== false) return;
  controller = new AbortController();
  const { signal } = controller;
  try {
    const result = await fetchCoverage(path, { signal: querySignal(signal) });
    if (!signal.aborted) detail.value = result;
  } catch (reason) {
    if (!signal.aborted) problem.value = reason instanceof Error ? reason.message : "缺口查询失败";
  }
});
onUnmounted(() => controller?.abort());
</script>
<template>
  <section class="panel coverage-panel" aria-label="数据覆盖与保留">
    <div class="iteration-toolbar">
      <strong>数据覆盖与保留</strong
      ><span v-for="(count, layer) in coverage.layers" :key="layer"
        >{{ layer === "none" ? "原包不可用" : layer }}：{{ count }} 段</span
      ><span>最近解析 {{ date(coverage.latest_analyzed_at) }}</span
      ><span v-if="coverage.pending">当前分段仍在采集或解析，尚未计入</span>
    </div>
    <p v-if="!Object.keys(coverage.layers).length" class="muted">
      该范围没有已发布分段；可能未采集、仍待解析或已过保留目标。
    </p>
    <p v-if="coverage.capture_modes?.summary || coverage.capture_modes?.lite" class="notice warning">
      选区含完整解析摘要 {{ coverage.capture_modes?.summary ?? 0 }} 段、精简字段摘要 {{ coverage.capture_modes?.lite ?? 0 }} 段。
      这些分段具有采集聚合，逐包及会话统计不可用。异常规则的可评估范围见异常事件。
    </p>
    <p v-if="coverage.partial_metadata" class="notice warning" role="status">
      该范围内部分逐包元数据不可用；各项统计以对应页面的可用范围为准，聚合按自身保留目标提供。
    </p>
    <p v-if="coverage.totals_from_aggregates" class="muted">
      部分总量来自已保留的分段统计，能精确覆盖选区的聚合计入总量。
    </p>
    <p v-if="coverage.totals_available === false" class="notice warning">
      该范围的完整总量不可用；聚合保留情况或时间边界不足以给出精确值。
    </p>
    <details
      v-if="(coverage.unavailable_count || gaps) && (detailPath || coverage.detail_included !== false)"
      @toggle="expanded = ($event.target as HTMLDetailsElement).open"
    >
      <summary>
        查看缺口和不可用范围（{{ coverage.unavailable_count }} 项数据范围 /
        {{ gaps }} 个采集缺口）
      </summary>
      <p v-if="problem" class="notice error">{{ problem }}</p>
      <p v-else-if="expanded && !detail && coverage.detail_included === false" role="status">正在查询缺口与留存明细…</p>
      <ul v-else>
        <li
          v-for="(item, i) in visible.unavailable_ranges.slice(0, 20)"
          :key="i"
        >
          {{ date(item.start) }} — {{ date(item.end) }} ·
          {{
            item.kind === "raw"
              ? "原包"
              : item.kind === "aggregate"
                ? "聚合"
                : "包元数据"
          }}不可用{{ item.reason === "adaptive_summary" ? "（摘要采集）" : "" }}
        </li>
        <li v-for="gap in visible.gaps" :key="gap.id">
          {{ date(gap.started_at) }} —
          {{ gap.ended_at ? date(gap.ended_at) : "尚未结束" }} ·
          {{ gap.message }}
        </li>
      </ul>
    </details>
  </section>
</template>
<style scoped>
.coverage-panel {
  padding: 16px 22px;
  margin: 16px 0;
  font-size: 12px;
}
.iteration-toolbar {
  margin: 0 0 8px;
  gap: 18px;
}
.coverage-panel ul {
  padding-left: 20px;
  line-height: 1.9;
}
.coverage-panel summary {
  cursor: pointer;
}
.coverage-panel .notice {
  margin: 10px 0;
}
</style>
