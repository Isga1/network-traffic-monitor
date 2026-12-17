<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { APIError, date, number, query, querySignal, request, type Page } from "../../api/index";
import { actionNames, detectionNames, evidenceReasons, severityNames, type DetectionEvaluation, type DetectionEvent, type DetectionMetric, type DetectionPreset, type DetectionSeverity } from "../../detection-ui";
import type { TimeRange } from "../../analysis-time";
import { checkedPage, usePageSize } from "../../table-query";
import PageControls from "../common/PageControls.vue";

const props = defineProps<{ root: string; scope: TimeRange; tick: number; revision: number }>();
const emit = defineEmits<{ evidence: [event: DetectionEvent]; rules: [] }>();
type EvaluationCoverage = { status: string; reason: string };
type Visibility = { http_requests: number; http_responses: number; encrypted_web: number };
type EvaluationResult = {
  changed_windows: number; limited: boolean; evaluation_coverage?: EvaluationCoverage;
  evaluation_rules?: DetectionEvaluation[]; dry_run?: boolean; visibility?: Visibility;
  preview?: { rule_name: string; metric: DetectionMetric; action: string; window_start: string;
    source_ip: string; peer_ip: string | null; port: number | null; observed: number; severity: DetectionSeverity | null }[];
};
type EventPage = Page<DetectionEvent> & { evaluation_coverage?: EvaluationCoverage | null; evaluation_rules?: DetectionEvaluation[]; evaluation_range?: TimeRange | null; evaluation_visibility?: Visibility | null; runtime: { pending: number; skipped: number; failed: number } };
const page = ref<EventPage>(), busy = ref(false), error = ref(""), notice = ref("");
const presets = ref<DetectionPreset[]>();
const profile = ref("");
const trial = ref<EvaluationResult>();
const evaluating = ref(false);
const visibility = computed(() => trial.value ? trial.value.visibility : page.value?.evaluation_visibility);
const evaluationLabels = { evaluated: "可评估", partial: "部分可评估", not_evaluable: "不可评估" };
const statusLabels = { active: "观测中", ended: "观测结束 · 未确认恢复", recovered: "已恢复" };
let evaluationController: AbortController | undefined;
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
async function loadPresets() {
  const root = props.root.replace(/\/(?:analysis\/monitors|captures)\/[^/]+$/, "");
  try {
    presets.value = (await request<{ items: DetectionPreset[] }>(root + "/detection/presets")).items;
  } catch {
    presets.value = undefined;
  }
}
async function evaluate(dryRun = false) {
  evaluationController?.abort();
  const active = evaluationController = new AbortController();
  evaluating.value = true;
  notice.value = "";
  error.value = "";
  trial.value = undefined;
  try {
    const rules = dryRun ? presets.value?.find((item) => item.id === profile.value)?.rules : undefined;
    const result = await request<EvaluationResult>(props.root + "/events/evaluate", {
      method: "POST", headers: { "Content-Type": "application/json" }, signal: querySignal(active.signal),
      body: JSON.stringify({ start: props.scope.start || null, end: props.scope.end || null, dry_run: dryRun, rules }),
    });
    if (active.signal.aborted) return;
    if (dryRun) {
      trial.value = result;
      notice.value = result.dry_run
        ? `本次回测模拟 ${number(result.changed_windows)} 次状态变化${result.limited ? "，达到特征读取上限" : ""}。`
        : "当前节点未提供回测结果。";
      return;
    }
    notice.value = `更新 ${number(result.changed_windows)} 个命中窗口或告警状态${result.limited ? "，达到单次评估上限" : ""}。`;
    await load();
  } catch (reason) {
    if (!active.signal.aborted) error.value = message(reason);
  } finally {
    if (evaluationController === active) {
      evaluating.value = false;
      evaluationController = undefined;
    }
  }
}
onMounted(() => { void load(); void loadPresets(); });
onUnmounted(() => {
  generation++;
  controller?.abort();
  evaluationController?.abort();
});
watch(() => [props.tick, props.revision], ([, revision], [, old]) => {
  if (revision !== old) {
    evaluationController?.abort();
    notice.value = "";
    trial.value = undefined;
    void load(0, true);
  } else if (!busy.value && !controller && !evaluating.value) void load(page.value?.offset, true);
});
</script>
<template>
  <section class="panel">
    <div class="panel-header">
      <div><h2>异常事件</h2><p>事件按节点、规则版本和关联实体归并。</p></div>
      <div class="inline-actions"><button class="button small" @click="emit('rules')">管理检测规则</button>
        <button class="button small" :disabled="busy || evaluating" @click="evaluate()">评估选区</button></div>
    </div>
    <div v-if="presets" class="inline-actions detection-trial">
      <label>回测策略
        <select v-model="profile" :disabled="evaluating"><option value="">当前已启用策略</option>
          <option v-for="item in presets" :key="item.id" :value="item.id">{{ item.name }}</option>
        </select>
      </label>
      <button class="button small" :disabled="busy || evaluating" @click="evaluate(true)">回测选区</button>
      <small>按报文时间模拟，选区最长一小时。回测结果不会写入告警。</small>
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
    <section v-if="(trial?.evaluation_rules ?? page?.evaluation_rules)?.length" class="detection-trial">
      <h3>{{ trial ? "回测结果" : "最近评估范围" }}</h3>
      <p v-if="!trial && page?.evaluation_range">{{ date(page.evaluation_range.start) }} 至 {{ date(page.evaluation_range.end) }}</p>
      <div class="table-scroll"><table aria-label="规则可评估性">
        <thead><tr><th>规则</th><th>状态</th><th>可评估窗口</th><th>限制</th><th v-if="trial">模拟状态变化</th></tr></thead>
        <tbody><tr v-for="item in trial?.evaluation_rules ?? page?.evaluation_rules" :key="item.rule_id">
          <td>{{ item.rule_name }}</td><td>{{ evaluationLabels[item.status] }}</td><td>{{ number(item.evaluated_windows) }}</td>
          <td>{{ Object.entries(item.unavailable).map(([key, count]) => `${evidenceReasons[key] ?? key} ${count}`).join(" · ") || "—" }}</td>
          <td v-if="trial">{{ Object.entries(item.actions).map(([key, count]) => `${actionNames[key] ?? key} ${count}`).join(" · ") || "—" }}</td>
        </tr></tbody>
      </table></div>
      <details v-if="trial?.preview?.length"><summary>模拟事件详情</summary>
        <ul><li v-for="(item, index) in trial.preview" :key="index">
          {{ date(item.window_start) }} · {{ item.rule_name }} · {{ actionNames[item.action] ?? item.action }}
          · {{ item.source_ip || "范围内流量" }} {{ item.peer_ip || "" }} {{ item.port ?? "" }}
          · 观测值 {{ number(item.observed) }}{{ item.severity ? " · " + severityNames[item.severity] : "" }}
        </li></ul>
      </details>
      <small v-if="visibility">读取段内明文 HTTP 请求 {{ number(visibility.http_requests || 0) }} / 响应 {{ number(visibility.http_responses || 0) }}
        · TLS / QUIC 帧 {{ number(visibility.encrypted_web || 0) }}</small>
      <small>HTTP 路径规则需要明文请求及响应。SSH 规则只能使用建连元数据。</small>
    </section>
    <template v-if="page">
      <div class="table-scroll"><table aria-label="异常事件">
        <thead><tr><th>事件 / 状态</th><th>关联端点</th><th>命中窗口</th><th>峰值 / 阈值</th><th>证据</th></tr></thead>
        <tbody><tr v-for="event in page.items" :key="event.event_id">
          <td><strong>{{ detectionNames[event.metric] }}</strong><small>{{ event.rule_name }} v{{ event.rule_revision }} · {{ statusLabels[event.status] }}</small></td>
          <td>{{ event.source_ip || "范围内流量" }}<small v-if="event.peer_ip || event.port">关联 {{ event.peer_ip || "端口" }} {{ event.port ?? "" }}</small></td>
          <td>{{ date(event.started_at) }} 至 {{ date(event.ended_at) }}<small>合并 {{ event.matched_windows }} 窗 · {{ event.partial ? "覆盖不完整" : "窗口覆盖已确认" }}</small></td>
          <td>{{ number(event.peak) }} / ≥ {{ number(event.threshold) }}<small>{{ severityNames[event.severity] }}</small></td>
          <td>
            <button v-if="event.evidence.metadata" class="text-button" @click="emit('evidence', event)">查看证据</button>
            <small v-else>逐包证据不可用</small>
            <small v-if="event.recovered_at">恢复 {{ date(event.recovered_at) }}</small>
            <small v-if="event.suppressed_windows">抑制 {{ number(event.suppressed_windows) }} 窗</small>
            <details v-if="event.observation && event.policy_snapshot">
              <summary>判定依据</summary>
              <small>窗口 {{ event.policy_snapshot.window_seconds }} 秒 · 最少样本 {{ event.policy_snapshot.minimum_samples }} · 持续 {{ event.policy_snapshot.duration_seconds }} 秒</small>
              <small>观测 {{ number(event.observation.observed) }} · 样本 {{ number(event.observation.samples) }} · 确认 {{ number(event.observation.confirmed) }} · 失败 {{ number(event.observation.failures) }}</small>
              <small v-if="event.observation.failure_ratio !== null">已确认失败占样本 {{ (event.observation.failure_ratio * 100).toFixed(1) }}%</small>
              <small v-if="event.observation.baseline !== null">基线 {{ number(event.observation.baseline) }}</small>
              <small v-if="event.observation.examples.length">证据样本 {{ event.observation.examples.join("、") }}</small>
              <small v-for="id in event.observation.capture_ids" :key="id">分段 {{ id }}</small>
            </details>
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

<style scoped>
.detection-trial { margin-bottom: 1rem; }
.detection-trial label { display: flex; align-items: center; gap: .5rem; }
.detection-trial h3 { margin: 0 0 .5rem; font-size: .95rem; }
details { margin: .35rem 0; }
summary { cursor: pointer; }
</style>
