<script setup lang="ts">
import { onMounted, reactive, ref } from "vue";
import { request, APIError } from "../api";
import { detectionNames, type DetectionMetric } from "../detection-ui";

const props = defineProps<{ apiPrefix: string }>();
type Rule = { rule_id: string; name: string; metric: DetectionMetric; threshold: number;
  window_seconds: number; severity: "warning" | "critical"; enabled: boolean; revision: number };
const fresh = () => ({ name: "", metric: "port_scan" as DetectionMetric,
  threshold: 10, window_seconds: 30, severity: "warning" as "warning" | "critical", enabled: true });
const form = reactive(fresh());
const id = ref("");
const items = ref<Rule[]>([]);
const error = ref(""), busy = ref(false);
const root = () => props.apiPrefix + "/detection/rules";
const message = (reason: unknown) => reason instanceof APIError && reason.status === 404
  ? "节点未提供异常检测规则，请更新 Agent。"
  : reason instanceof Error ? reason.message : "规则请求失败";
async function load() {
  try {
    items.value = (await request<{ items: Rule[] }>(root())).items;
    error.value = "";
  } catch (reason) {
    error.value = message(reason);
  }
}
function edit(rule?: Rule) {
  id.value = rule?.rule_id || "";
  const next = fresh();
  if (rule) for (const key of Object.keys(next) as (keyof typeof next)[]) Object.assign(next, { [key]: rule[key] });
  Object.assign(form, next);
}
async function save() {
  busy.value = true;
  error.value = "";
  try {
    await request(root() + (id.value ? "/" + id.value : ""), {
      method: id.value ? "PUT" : "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(form),
    });
    edit();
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
    await request(root() + "/" + rule.rule_id, { method: "DELETE" });
    if (id.value === rule.rule_id) edit();
    await load();
  } catch (reason) {
    error.value = message(reason);
  }
}
onMounted(load);
</script>
<template>
  <section class="panel detection-rules">
    <div class="panel-header"><div><h2>异常检测规则</h2><p>按任务的 UTC 时间窗口评估已发布报文。</p></div></div>
    <form class="flow-filters" @submit.prevent="save">
      <input v-model="form.name" required maxlength="80" placeholder="检测规则名称" aria-label="检测规则名称" />
      <select v-model="form.metric" aria-label="检测类型"><option v-for="(label, key) in detectionNames" :key="key" :value="key">{{ label }}</option></select>
      <label>窗口秒数 <input v-model.number="form.window_seconds" type="number" required min="5" max="300" step="1" /></label>
      <label>触发阈值 <input v-model.number="form.threshold" type="number" required min="1" max="50000" step="1" /></label>
      <select v-model="form.severity" aria-label="检测严重度"><option value="warning">警告</option><option value="critical">严重</option></select>
      <label><input v-model="form.enabled" type="checkbox" />启用检测</label>
      <button class="button primary small" type="submit" :disabled="busy">{{ id ? "保存检测规则" : "添加检测规则" }}</button>
      <button v-if="id" class="text-button" type="button" @click="edit()">取消编辑</button>
    </form>
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
    <div class="table-scroll" v-if="items.length"><table aria-label="异常检测规则">
      <thead><tr><th>规则</th><th>类型</th><th>窗口 / 阈值</th><th>状态</th><th>操作</th></tr></thead>
      <tbody><tr v-for="rule in items" :key="rule.rule_id">
        <td>{{ rule.name }}<small>版本 {{ rule.revision }}</small></td>
        <td>{{ detectionNames[rule.metric] }}</td><td>{{ rule.window_seconds }} 秒 / ≥ {{ rule.threshold }}</td>
        <td>{{ rule.enabled ? "启用" : "停用" }}</td>
        <td class="inline-actions"><button class="text-button" @click="edit(rule)">编辑检测规则</button>
          <button class="text-button danger-text" @click="remove(rule)">删除检测规则</button></td>
      </tr></tbody>
    </table></div>
  </section>
</template>
<style scoped>
input[type="number"] { width: 5rem; min-width: 0; }
</style>
