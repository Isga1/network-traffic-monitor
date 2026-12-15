<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from "vue";
import { APIError, date, number, query, querySignal, request, type Page } from "../api";
import { detectionNames, type DetectionEvent } from "../detection-ui";
import type { TimeRange } from "../analysis-time";
import { checkedPage, usePageSize } from "../table-query";
import PageControls from "./PageControls.vue";

const props = defineProps<{ root: string; scope: TimeRange; tick: number; revision: number }>();
const emit = defineEmits<{ evidence: [event: DetectionEvent]; rules: [] }>();
type EvaluationCoverage = { status: string; reason: string };
type EventPage = Page<DetectionEvent> & { evaluation_coverage?: EvaluationCoverage | null; runtime: { pending: number; skipped: number; failed: number } };
const page = ref<EventPage>(), busy = ref(false), error = ref(""), notice = ref("");
const size = usePageSize("events", 20);
let generation = 0;
let controller: AbortController | undefined;
function message(reason: unknown) {
  return reason instanceof APIError && reason.status === 404 ? "该数据来源未提供异常事件接口。"
    : reason instanceof Error ? reason.message : "异常事件查询失败";
}
async function load(offset = 0, automatic = false) {
  const current = ++generation;
  controller?.abort();
  const active = controller = new AbortController();
  if (!automatic) busy.value = true;
  try {
    const result = await checkedPage((position) => request<EventPage>(
      props.root + "/events" + query({ ...props.scope, limit: size.value, offset: position }),
      { signal: querySignal(active.signal) },
    ), offset);
    if (current === generation) {
      page.value = result as EventPage;
      error.value = "";
    }
  } catch (reason) {
    if (current === generation) error.value = message(reason);
  } finally {
    if (current === generation) {
      busy.value = false;
      controller = undefined;
    }
  }
}
async function evaluate() {
  busy.value = true;
  notice.value = "";
  try {
    const result = await request<{ changed_windows: number; limited: boolean; evaluation_coverage?: EvaluationCoverage }>(props.root + "/events/evaluate", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ start: props.scope.start || null, end: props.scope.end || null }),
    });
    notice.value = `更新 ${number(result.changed_windows)} 个命中窗口${result.limited ? "，达到单次评估上限" : ""}${result.evaluation_coverage ? "，部分范围不可评估" : ""}`;
    await load();
  } catch (reason) {
    error.value = message(reason);
  } finally {
    busy.value = false;
  }
}
onMounted(() => load());
onUnmounted(() => {
  generation++;
  controller?.abort();
});
watch(() => [props.tick, props.revision], ([, revision], [, old]) => {
  if (revision !== old) void load(0, true);
  else if (!busy.value && !controller) void load(page.value?.offset, true);
});
</script>
<template>
  <section class="panel">
    <div class="panel-header">
      <div><h2>异常事件</h2><p>事件按节点、规则版本和关联实体归并。</p></div>
      <div class="inline-actions"><button class="button small" @click="emit('rules')">管理检测规则</button>
        <button class="button small" :disabled="busy" @click="evaluate">评估选区</button></div>
    </div>
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <p v-if="page?.runtime.pending || page?.runtime.skipped || page?.runtime.failed" class="notice">
      节点检测队列待处理 {{ page.runtime.pending }} · 压力跳过 {{ page.runtime.skipped }} · 执行失败 {{ page.runtime.failed }}
    </p>
    <p v-if="page?.evaluation_coverage" class="notice warning">
      {{ page.evaluation_coverage.status === "not_evaluable_on_capture"
        ? "当前批次缺少逐包顺序及会话证据，相关异常规则不可评估。"
        : "选区内部分时段缺少逐包顺序与会话证据，相关异常规则在这些时段不可评估。" }}
    </p>
    <template v-if="page">
      <div class="table-scroll"><table aria-label="异常事件">
        <thead><tr><th>事件 / 状态</th><th>关联端点</th><th>命中窗口</th><th>峰值 / 阈值</th><th>证据</th></tr></thead>
        <tbody><tr v-for="event in page.items" :key="event.event_id">
          <td><strong>{{ detectionNames[event.metric] }}</strong><small>{{ event.rule_name }} v{{ event.rule_revision }} · {{ event.status === "active" ? "观测中" : "已结束" }}</small></td>
          <td>{{ event.source_ip }}<small v-if="event.peer_ip || event.port">关联 {{ event.peer_ip || "端口" }} {{ event.port ?? "" }}</small></td>
          <td>{{ date(event.started_at) }} 至 {{ date(event.ended_at) }}<small>合并 {{ event.matched_windows }} 窗 · {{ event.partial ? "覆盖不完整" : "窗口覆盖已确认" }}</small></td>
          <td>{{ number(event.peak) }} / ≥ {{ number(event.threshold) }}<small>{{ event.severity === "critical" ? "严重" : "警告" }}</small></td>
          <td>
            <button v-if="event.evidence.metadata" class="text-button" @click="emit('evidence', event)">查看证据</button>
            <small v-else>逐包证据不可用</small>
            <small>保护 {{ event.evidence.protected }} 段 · 完整 {{ event.evidence.full }} / 截断 {{ event.evidence.truncated }}</small>
          </td>
        </tr></tbody>
      </table></div>
      <p v-if="!page.items.length && page.evaluation_coverage?.status !== 'not_evaluable_on_capture'" class="empty">
        {{ page.evaluation_coverage ? "已评估范围内暂无保存的异常事件。" : "选区内暂无保存的异常事件。" }}
      </p>
      <div class="table-footer"><span>共 {{ page.total }} 个事件</span>
        <PageControls label="事件" :page="page" :size="size" :busy="busy"
          @page="load($event)" @size="size = $event; load()" /></div>
    </template>
  </section>
</template>
