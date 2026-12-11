<script setup lang="ts">
import type { AnalysisCoverage } from "../api";
import { date } from "../api";
defineProps<{ coverage: AnalysisCoverage }>();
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
    <p v-if="coverage.partial_metadata" class="notice warning" role="status">
      该范围内部分逐包元数据不可用；列表和会话只显示仍可查询的内容，聚合按自身保留目标提供。
    </p>
    <p v-if="coverage.totals_from_aggregates" class="muted">
      总量使用仍保留的最细聚合粒度；时间边界以聚合桶为准。
    </p>
    <p v-if="coverage.totals_available === false" class="notice warning">
      该范围的完整总量不可用；聚合保留情况或时间边界不足以给出精确值。
    </p>
    <details v-if="coverage.unavailable_count || coverage.gaps.length">
      <summary>
        查看缺口和不可用范围（{{ coverage.unavailable_count }} 项数据范围 /
        {{ coverage.gaps.length }} 个采集缺口）
      </summary>
      <ul>
        <li
          v-for="(item, i) in coverage.unavailable_ranges.slice(0, 20)"
          :key="i"
        >
          {{ date(item.start) }} — {{ date(item.end) }} ·
          {{
            item.kind === "raw"
              ? "原包"
              : item.kind === "aggregate"
                ? "聚合"
                : "包元数据"
          }}不可用
        </li>
        <li v-for="gap in coverage.gaps" :key="gap.id">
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
