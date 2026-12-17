<script setup lang="ts">
import { onMounted, reactive, ref, watch } from "vue";
import Icon from "../common/AppIcon.vue";
import { request, number, directions, type AlertRule } from "../../api/index";
const props = defineProps<{ apiPrefix: string; sourceName: string }>();
const rules = ref<AlertRule[]>([]),
  error = ref(""),
  busy = ref(false),
  editing = ref(""),
  showForm = ref(false);
const defaults = () => ({
  name: "",
  metric: "packets_per_second" as AlertRule["metric"],
  direction: "all" as AlertRule["direction"],
  comparison: "gt" as AlertRule["comparison"],
  threshold: 100,
  severity: "warning" as AlertRule["severity"],
  enabled: true,
});
const form = reactive(defaults());
const message = (reason: unknown) =>
  reason instanceof Error ? reason.message : "规则操作失败";
let version = 0;
async function load() {
  const current = ++version;
  error.value = "";
  try {
    const data = await request<{ items: AlertRule[] }>(
      `${props.apiPrefix}/alert-rules`,
    );
    if (current === version) rules.value = data.items;
  } catch (reason) {
    if (current === version) error.value = message(reason);
  }
}
function edit(rule?: AlertRule) {
  editing.value = rule?.rule_id || "";
  Object.assign(form, rule ? body(rule) : defaults());
  showForm.value = true;
}
function body(rule: AlertRule) {
  return {
    name: rule.name,
    metric: rule.metric,
    direction: rule.direction,
    comparison: rule.comparison,
    threshold: rule.threshold,
    severity: rule.severity,
    enabled: rule.enabled,
  };
}
async function save() {
  busy.value = true;
  error.value = "";
  try {
    await request(
      `${props.apiPrefix}/alert-rules${editing.value ? "/" + editing.value : ""}`,
      {
        method: editing.value ? "PUT" : "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(form),
      },
    );
    showForm.value = false;
    await load();
  } catch (reason) {
    error.value = message(reason);
  } finally {
    busy.value = false;
  }
}
async function toggle(rule: AlertRule) {
  busy.value = true;
  try {
    await request(`${props.apiPrefix}/alert-rules/${rule.rule_id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...body(rule), enabled: !rule.enabled }),
    });
    await load();
  } catch (reason) {
    error.value = message(reason);
  } finally {
    busy.value = false;
  }
}
async function remove(rule: AlertRule) {
  busy.value = true;
  try {
    await request(`${props.apiPrefix}/alert-rules/${rule.rule_id}`, {
      method: "DELETE",
    });
    await load();
  } catch (reason) {
    error.value = message(reason);
  } finally {
    busy.value = false;
  }
}
watch(
  () => props.apiPrefix,
  () => {
    version++;
    rules.value = [];
    showForm.value = false;
    void load();
  },
);
onMounted(load);
</script>
<template>
  <div v-if="error" class="notice error" role="alert">
    <span>{{ error }}</span
    ><button class="text-button" @click="load">重试</button>
  </div>
  <section class="panel rules-panel">
    <div class="panel-header">
      <div>
        <h2>
          阈值规则 · {{ sourceName
          }}<span class="count-pill">{{ rules.length }}</span>
        </h2>
        <p>每秒包数或原始帧字节数，按包方向独立判断</p>
      </div>
      <button class="button primary small" @click="edit()">
        <Icon name="filter" :size="16" />新建规则
      </button>
    </div>
    <form v-if="showForm" class="rule-form" @submit.prevent="save">
      <h3>{{ editing ? "编辑规则" : "新建阈值规则" }}</h3>
      <label
        >规则名称<input
          v-model="form.name"
          aria-label="规则名称"
          required
          maxlength="80"
          placeholder="例如：入站流量突增" /></label
      ><label
        >统计指标<select v-model="form.metric" aria-label="统计指标">
          <option value="packets_per_second">每秒包数（包/s）</option>
          <option value="bytes_per_second">每秒字节数（B/s）</option>
        </select></label
      ><label
        >包方向<select v-model="form.direction" aria-label="规则包方向">
          <option value="all">全部方向</option>
          <option
            v-for="(label, value) in directions"
            :key="value"
            :value="value"
          >
            {{ label }}
          </option>
        </select></label
      ><label
        >比较方式<select v-model="form.comparison" aria-label="比较方式">
          <option value="gt">大于 &gt;</option>
          <option value="gte">大于或等于 ≥</option>
        </select></label
      ><label
        >阈值<input
          v-model.number="form.threshold"
          aria-label="规则阈值"
          type="number"
          step="any"
          min="0.000001"
          max="9000000000000000"
          required /></label
      ><label
        >告警级别<select v-model="form.severity" aria-label="告警级别">
          <option value="warning">警告</option>
          <option value="critical">严重</option>
        </select></label
      ><label class="checkbox-label"
        ><input v-model="form.enabled" type="checkbox" />启用此规则</label
      >
      <div class="rule-form-footer">
        <span>新批次完成时自动评估；历史批次可在告警页手动评估。</span
        ><button type="button" class="button small" @click="showForm = false">
          取消</button
        ><button type="submit" class="button primary small" :disabled="busy">
          保存规则
        </button>
      </div>
    </form>
    <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th>规则名称 / 版本</th>
            <th>指标</th>
            <th>方向</th>
            <th class="numeric">触发条件</th>
            <th>级别</th>
            <th>状态</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="rule in rules" :key="rule.rule_id">
            <td>
              <strong>{{ rule.name }}</strong
              ><small>版本 {{ rule.revision }}</small>
            </td>
            <td>
              {{
                rule.metric === "packets_per_second" ? "每秒包数" : "每秒字节数"
              }}
            </td>
            <td>
              {{
                rule.direction === "all"
                  ? "全部方向"
                  : directions[rule.direction]
              }}
            </td>
            <td class="numeric">
              {{ rule.comparison === "gt" ? ">" : "≥" }}
              {{ number(rule.threshold) }}
              {{ rule.metric === "packets_per_second" ? "包/s" : "B/s" }}
            </td>
            <td>
              <span
                class="badge"
                :class="rule.severity === 'critical' ? 'red' : 'amber'"
                >{{ rule.severity === "critical" ? "严重" : "警告" }}</span
              >
            </td>
            <td>
              <button
                class="rule-toggle"
                :class="{ enabled: rule.enabled }"
                :disabled="busy"
                :aria-label="`${rule.enabled ? '停用' : '启用'}规则 ${rule.name}`"
                @click="toggle(rule)"
              >
                {{ rule.enabled ? "已启用" : "已停用" }}
              </button>
            </td>
            <td>
              <div class="inline-actions">
                <button class="text-button" @click="edit(rule)">编辑</button
                ><button
                  class="text-button muted"
                  :disabled="busy"
                  @click="remove(rule)"
                >
                  删除
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-if="!rules.length" class="empty">
        暂无规则。新建一条阈值规则后，后续批次将自动检测。
      </div>
    </div>
    <div class="rule-note">
      <Icon
        name="info"
        :size="15"
      />修改规则会产生新版本；已产生的告警保留当时的名称、阈值和观测值。删除规则也会保留历史告警。
    </div>
  </section>
</template>
