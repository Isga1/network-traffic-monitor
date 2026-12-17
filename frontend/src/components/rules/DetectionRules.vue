<script setup lang="ts">
import { computed, onMounted, reactive, ref } from "vue";
import { request, APIError } from "../../api/index";
import { detectionNames, severityNames, type DetectionMetric, type DetectionPolicy,
  type DetectionPreset, type DetectionRule } from "../../detection-ui";

const props = defineProps<{ apiPrefix: string }>();
type Rule = DetectionRule & { rule_id: string; revision: number; preset?: string };
const defaults = (): DetectionPolicy => ({
  minimum_samples: 5, duration_seconds: 0, minimum_failure_ratio: 0, baseline_multiplier: 3,
  recovery_ratio: .5, recovery_seconds: 60, suppress_seconds: 120, escalate_after_seconds: 300,
  whitelist: [], scope: { kind: "all", direction: "all", sources: [], destinations: [], ports: [] },
});
const fresh = () => ({
  name: "", metric: "port_scan" as DetectionMetric, threshold: 20,
  window_seconds: 30, severity: "warning" as DetectionRule["severity"], enabled: true,
});
const form = reactive(fresh());
const policy = reactive(defaults());
const lists = reactive({ sources: "", destinations: "", whitelist: "", ports: "" });
const id = ref("");
const items = ref<Rule[]>([]), presets = ref<DetectionPreset[]>([]), preset = ref("");
const selected = computed(() => presets.value.find((entry) => entry.id === preset.value));
const rateRule = computed(() => form.metric.endsWith("_spike"));
const thresholdLabel = computed(() => form.metric === "bytes_spike" ? "最低字节/秒" :
  form.metric === "pps_spike" ? "最低包/秒" : "触发阈值");
const error = ref(""), notice = ref(""), busy = ref(false);
const root = () => props.apiPrefix + "/detection";
const split = (value: string) => value.split(/[,，\s]+/).filter(Boolean);
const message = (reason: unknown) => reason instanceof APIError && reason.status === 404
  ? "节点未提供此检测策略接口。"
  : reason instanceof Error ? reason.message : "规则请求失败";
async function load() {
  try {
    items.value = (await request<{ items: Rule[] }>(root() + "/rules")).items;
    error.value = "";
  } catch (reason) {
    error.value = message(reason);
  }
}
async function loadPresets() {
  try {
    presets.value = (await request<{ items: DetectionPreset[] }>(root() + "/presets")).items;
  } catch (reason) {
    if (!(reason instanceof APIError && reason.status === 404)) error.value = message(reason);
  }
}
function edit(rule?: Rule) {
  id.value = rule?.rule_id || "";
  const next = fresh();
  if (rule) for (const key of Object.keys(next) as (keyof typeof next)[]) Object.assign(next, { [key]: rule[key] });
  Object.assign(form, next);
  if (!rule?.policy && rule) {
    // Editing an older rule leaves its minimum sample count low enough to
    // represent its original behavior until the owner adjusts the policy.
    Object.assign(policy, defaults(), { minimum_samples: 1 });
  } else Object.assign(policy, defaults(), rule?.policy || {});
  Object.assign(lists, {
    sources: policy.scope.sources.join(", "), destinations: policy.scope.destinations.join(", "),
    whitelist: policy.whitelist.join(", "), ports: policy.scope.ports.join(", "),
  });
}
async function save() {
  busy.value = true;
  error.value = "";
  notice.value = "";
  try {
    const payload = presets.value.length ? { ...form, policy: { ...policy, whitelist: split(lists.whitelist),
      scope: { ...policy.scope, sources: split(lists.sources), destinations: split(lists.destinations), ports: split(lists.ports).map(Number) } } } : form;
    await request(root() + "/rules" + (id.value ? "/" + id.value : ""), {
      method: id.value ? "PUT" : "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    edit();
    await load();
  } catch (reason) {
    error.value = message(reason);
  } finally {
    busy.value = false;
  }
}
async function applyPreset() {
  if (!selected.value) return;
  busy.value = true;
  error.value = "";
  notice.value = "";
  try {
    const result = await request<{ created: number }>(root() + "/presets/" + selected.value.id, { method: "POST" });
    notice.value = `新增 ${result.created} 条规则`;
    await load();
  } catch (reason) {
    error.value = message(reason);
  } finally {
    busy.value = false;
  }
}
async function remove(rule: Rule) {
  if (!window.confirm(`删除检测规则“${rule.name}”？历史事件会保留其规则快照。`)) return;
  try {
    await request(root() + "/rules/" + rule.rule_id, { method: "DELETE" });
    if (id.value === rule.rule_id) edit();
    await load();
  } catch (reason) {
    error.value = message(reason);
  }
}
onMounted(async () => { await Promise.all([load(), loadPresets()]); });
</script>
<template>
  <section class="panel detection-rules">
    <div class="panel-header"><div><h2>异常检测策略</h2><p>以报文时间和特征覆盖评估实时任务与离线批次。</p></div></div>
    <div v-if="presets.length" class="iteration-toolbar">
      <label>场景预设 <select v-model="preset" aria-label="场景预设">
        <option value="">选择场景</option>
        <option v-for="entry in presets" :key="entry.id" :value="entry.id">{{ entry.name }}</option>
      </select></label>
      <button class="button small" :disabled="busy || !selected" @click="applyPreset">应用预设</button>
      <span v-if="selected" class="muted">{{ selected.rules.length }} 条规则 · 起始参数，可用历史回测校核。</span>
    </div>
    <form class="rule-form" @submit.prevent="save">
      <div class="flow-filters">
        <input v-model="form.name" required maxlength="80" placeholder="检测规则名称" aria-label="检测规则名称" />
        <select v-model="form.metric" aria-label="检测类型"><option v-for="(label, key) in detectionNames" :key="key" :value="key">{{ label }}</option></select>
        <label>窗口秒数 <input v-model.number="form.window_seconds" type="number" required min="5" max="300" step="1" /></label>
        <label>{{ thresholdLabel }} <input v-model.number="form.threshold" type="number" required min="1" max="1000000000000" step="1" /></label>
        <select v-model="form.severity" aria-label="检测严重度"><option v-for="(label, key) in severityNames" :key="key" :value="key">{{ label }}</option></select>
        <label><input v-model="form.enabled" type="checkbox" />启用检测</label>
      </div>
      <details v-if="presets.length" class="rule-details">
        <summary>样本、作用范围与告警条件</summary>
        <div class="rule-options">
          <label>最低样本量 <input v-model.number="policy.minimum_samples" type="number" min="1" max="50000" required /></label>
          <label>持续触发秒数 <input v-model.number="policy.duration_seconds" type="number" min="0" max="1200" required /></label>
          <label v-if="!rateRule">最低失败比例 <input v-model.number="policy.minimum_failure_ratio" type="number" min="0" max="1" step=".01" required /></label>
          <label v-else>相对基线倍数 <input v-model.number="policy.baseline_multiplier" type="number" min="1.1" max="20" step=".1" required /></label>
          <label>恢复到阈值比例 <input v-model.number="policy.recovery_ratio" type="number" min=".1" max=".95" step=".01" required /></label>
          <label>持续恢复秒数 <input v-model.number="policy.recovery_seconds" type="number" min="5" max="1200" required /></label>
          <label>恢复后抑制秒数 <input v-model.number="policy.suppress_seconds" type="number" min="0" max="3600" required /></label>
          <label>升级所需秒数（0 关闭）<input v-model.number="policy.escalate_after_seconds" type="number" min="0" max="3600" required /></label>
          <label>任务类型 <select v-model="policy.scope.kind"><option value="all">全部</option><option value="monitor">持续监控</option><option value="capture">独立批次</option></select></label>
          <label>方向 <select v-model="policy.scope.direction"><option value="all">全部</option><option value="inbound">入站</option><option value="outbound">出站</option><option value="unknown">未知</option></select></label>
          <label>源 IP 或 CIDR <input v-model="lists.sources" /></label>
          <label>目标 IP 或 CIDR <input v-model="lists.destinations" /></label>
          <label>目标端口 <input v-model="lists.ports" /></label>
          <label>白名单 IP 或 CIDR <input v-model="lists.whitelist" /></label>
        </div>
      </details>
      <div class="inline-actions">
        <button class="button primary small" type="submit" :disabled="busy">{{ id ? "保存检测规则" : "添加检测规则" }}</button>
        <button v-if="id" class="text-button" type="button" @click="edit()">取消编辑</button>
      </div>
    </form>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
    <div class="table-scroll" v-if="items.length"><table aria-label="异常检测规则">
      <thead><tr><th>规则</th><th>类型</th><th>窗口 / 阈值</th><th>状态</th><th>操作</th></tr></thead>
      <tbody><tr v-for="rule in items" :key="rule.rule_id">
        <td>{{ rule.name }}<small>版本 {{ rule.revision }}</small></td>
        <td>{{ detectionNames[rule.metric] }}</td><td>{{ rule.window_seconds }} 秒 / ≥ {{ rule.threshold }}</td>
        <td>{{ rule.enabled ? "启用" : "停用" }}<small>{{ severityNames[rule.severity] }}</small></td>
        <td class="inline-actions"><button class="text-button" @click="edit(rule)">编辑检测规则</button>
          <button class="text-button danger-text" @click="remove(rule)">删除检测规则</button></td>
      </tr></tbody>
    </table></div>
  </section>
</template>
<style scoped>
input[type="number"] { width: 5rem; min-width: 0; }
.rule-form { display: grid; gap: .65rem; padding: .8rem; }
.rule-details summary { cursor: pointer; }
.rule-options { display: grid; grid-template-columns: repeat(auto-fit, minmax(14rem, 1fr)); gap: .65rem; padding-block: .8rem; }
.rule-options label { display: grid; min-width: 0; gap: .35rem; }
</style>
