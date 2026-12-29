<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from "vue";
import { evaluateAlerts, fetchAlerts } from "@/api/alerts";
import { analysisPath } from "@/api/analysis";
import { querySignal } from "@/api/client";
import { checkedPage, usePageSize } from "@/composables/useTableQuery";
import type { Page, TrafficAlert } from "@/types";
import { date, number } from "@/utils/format";
import { directions } from "@/utils/labels";
import ParticipationNote from "./ParticipationNote.vue";
import Icon from "../common/AppIcon.vue";
import PageControls from "../common/PageControls.vue";
const props = defineProps<{
  captureId: string;
  apiPrefix: string;
  queryBase?: string;
  scopeRange?: { start: string; end: string };
  refreshTick?: number;
  rangeRevision?: number;
}>();
const emit = defineEmits<{ manageRules: []; evaluated: [total: number] }>();
const data = ref<Page<TrafficAlert>>({
    items: [],
    total: 0,
    limit: 20,
    offset: 0,
  }),
  error = ref(""),
  busy = ref(false),
  notice = ref("");
const root = () => analysisPath(props.apiPrefix, props.captureId, props.queryBase);
let disposed = false;
const size = usePageSize("alerts", 20);
let generation = 0;
let controller: AbortController | undefined;
onUnmounted(() => {
  disposed = true;
  controller?.abort();
});
const message = (reason: unknown) =>
  reason instanceof Error ? reason.message : "告警查询失败";
async function load(offset = 0, automatic = false) {
  const version = ++generation;
  controller?.abort();
  const active = controller = new AbortController();
  if (!automatic) {
    busy.value = true;
    error.value = "";
  }
  try {
    const result = await checkedPage((pageOffset) => fetchAlerts(
      root(), { ...props.scopeRange, limit: size.value, offset: pageOffset }, { signal: querySignal(active.signal) },
    ), offset);
    if (version === generation && !disposed) {
      if (!props.queryBase && (props.scopeRange?.start || props.scopeRange?.end) && !result.window_applied) {
        data.value = { items: [], total: 0, limit: size.value, offset: 0 };
        throw new Error("节点版本未提供选区告警查询，请更新 Agent。");
      }
      data.value = result;
      error.value = "";
    }
  } catch (reason) {
    if (version === generation && !disposed) error.value = message(reason);
  } finally {
    if (version === generation) {
      busy.value = false;
      controller = undefined;
    }
  }
}
async function evaluate() {
  busy.value = true;
  error.value = "";
  try {
    const result = await evaluateAlerts(root());
    if (disposed) return;
    notice.value = `本次新增 ${number(result.new_alerts)} 条告警，共 ${number(result.total_alerts)} 条`;
    emit("evaluated", result.total_alerts);
    await load();
  } catch (reason) {
    error.value = message(reason);
  } finally {
    busy.value = false;
  }
}
onMounted(() => load());
watch(() => [props.refreshTick, props.rangeRevision], ([, revision], [, previous]) => {
  if (revision !== previous) void load(0, true);
  else if (props.queryBase && !busy.value && !controller) void load(data.value.offset, true);
});
</script>
<template>
  <div v-if="error" class="notice error" role="alert">
    <span>{{ error }}</span><button
      class="text-button"
      @click="load(data.offset)"
    >
      重试
    </button>
  </div>
  <div v-if="notice" class="notice" role="status">{{ notice }}</div>
  <ParticipationNote :evidence="data.participation" :empty="data.total === 0" />
    <section class="panel alerts-panel">
    <div class="panel-header">
      <div>
        <h2>
          批次告警<span class="count-pill">{{ number(data.total) }}</span>
        </h2>
        <p>返回触发窗口与分析选区相交的告警，观测值保留触发窗口口径</p>
      </div>
      <div class="inline-actions">
        <button class="button small" @click="emit('manageRules')">
          管理规则</button
        ><button
          class="button primary small"
          :disabled="busy"
          @click="evaluate"
          v-if="!queryBase"
        >
          <Icon name="refresh" :size="15" />按当前规则评估
        </button>
      </div>
    </div>
    <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th>触发窗口</th>
            <th>规则 / 版本</th>
            <th>指标 / 方向</th>
            <th class="numeric">观测值</th>
            <th class="numeric">阈值</th>
            <th>级别</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="alert in data.items" :key="alert.alert_id">
            <td>
              {{ date(alert.window_start)
              }}<small>至 {{ date(alert.window_end, true) }}（不含）</small>
            </td>
            <td>
              <strong>{{ alert.rule_name }}</strong><small
                >版本 {{ alert.rule_revision }}</small
              >
            </td>
            <td>
              {{ alert.metric === "packets_per_second" ? "包/s" : "B/s"
              }}<small>{{
                alert.direction === "all"
                  ? "全部方向"
                  : directions[alert.direction]
              }}</small>
            </td>
            <td class="numeric alert-observed">
              {{ number(alert.observed_value) }}
            </td>
            <td class="numeric">
              {{ alert.comparison === "gt" ? ">" : "≥" }}
              {{ number(alert.threshold) }}
            </td>
            <td>
              <span
                class="badge"
                :class="alert.severity === 'critical' ? 'red' : 'amber'"
                >{{ alert.severity === "critical" ? "严重" : "警告" }}</span
              >
            </td>
          </tr>
        </tbody>
      </table>
      <div v-if="!data.items.length" class="empty">
        {{
          busy
            ? "正在读取告警…"
            : "当前批次暂无告警。可配置规则后评估历史数据。"
        }}
      </div>
    </div>
    <div class="table-footer">
      <span>共 {{ number(data.total) }} 条告警</span>
      <PageControls label="告警" :page="data" :size="size" :busy="busy"
        @page="load($event)" @size="size = $event; load()" />
    </div>
    <div class="rule-note">
      <Icon
        name="info"
        :size="15"
      />重复评估同一规则版本不会新增重复告警；历史告警快照持续保留。
    </div>
  </section>
</template>
