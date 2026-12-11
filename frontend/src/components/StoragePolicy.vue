<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import { request, bytes, date } from "../api";
const props = defineProps<{ apiPrefix: string }>();
interface Policy {
  raw_quota_bytes: number;
  full_hours: number;
  truncated_days: number;
  truncate_bytes: number;
  metadata_days: number;
  metadata_quota_bytes: number;
  seconds_days: number;
  minutes_days: number;
  hours_days: number;
}
interface Status {
  policy: Policy;
  usage: {
    used_bytes: number;
    reserved_bytes: number;
    accounted_bytes: number;
    metadata_bytes: number;
    metadata_accounting?: string;
    aggregate_bytes: number;
    protected_bytes: number;
    database_bytes: number;
  };
  layers: { layer: string; files: number; bytes: number }[];
  disk: { free_bytes: number; free_ratio: number; safe: boolean };
  pending_operations: number;
  last_cleanup: string | null;
  last_error: string | null;
  events: { id: number; reason: string; message: string; created_at: number }[];
}
const status = ref<Status | null>(null),
  form = ref<Policy | null>(null),
  error = ref(""),
  busy = ref(false),
  saved = ref("");
let timer: ReturnType<typeof setInterval> | undefined,
  disposed = false,
  fetching = false;
async function load() {
  if (fetching) return;
  fetching = true;
  try {
    const data = await request<Status>(props.apiPrefix + "/storage");
    if (!disposed) {
      status.value = data;
      if (!form.value) form.value = { ...data.policy };
    }
  } catch (e) {
    if (!disposed)
      error.value = e instanceof Error ? e.message : "读取存储状态失败";
  } finally {
    fetching = false;
  }
}
async function save() {
  if (!form.value) return;
  busy.value = true;
  error.value = "";
  saved.value = "";
  try {
    const data = await request<Status>(props.apiPrefix + "/storage", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(form.value),
    });
    if (!disposed) {
      status.value = data;
      form.value = { ...data.policy };
      saved.value = "策略已保存并应用";
    }
  } catch (e) {
    error.value = e instanceof Error ? e.message : "保存失败";
  } finally {
    busy.value = false;
  }
}
async function cleanup() {
  busy.value = true;
  error.value = "";
  try {
    await request(props.apiPrefix + "/storage/maintenance", { method: "POST" });
    await load();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "清理失败";
  } finally {
    busy.value = false;
  }
}
onMounted(() => {
  void load();
  timer = setInterval(() => void load(), 10000);
});
onUnmounted(() => {
  disposed = true;
  clearInterval(timer);
});
</script>
<template>
  <section class="panel iteration-panel" aria-label="存储策略">
    <div class="panel-header">
      <div>
        <h2>存储策略</h2>
        <p>容量是硬限制，保留时间是清理目标。异常保护也计入原包配额。</p>
      </div>
      <button class="button small" :disabled="busy" @click="cleanup">
        检查并清理
      </button>
    </div>
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
    <p v-if="saved" class="notice success" role="status">{{ saved }}</p>
    <template v-if="status && form">
      <div class="iteration-stats">
        <div>
          <small>原包与预留 / 配额</small
          ><strong
            >{{ bytes(status.usage.accounted_bytes) }} /
            {{ bytes(status.policy.raw_quota_bytes) }}</strong
          ><span
            >文件 {{ bytes(status.usage.used_bytes) }} · 预留
            {{ bytes(status.usage.reserved_bytes) }}</span
          >
        </div>
        <div>
          <small>逐包元数据及流</small
          ><strong>{{ bytes(status.usage.metadata_bytes) }}</strong
          ><span>数据库主文件 {{ bytes(status.usage.database_bytes) }}</span>
        </div>
        <div>
          <small>磁盘剩余</small
          ><strong
            >{{ bytes(status.disk.free_bytes) }} ·
            {{ (status.disk.free_ratio * 100).toFixed(1) }}%</strong
          ><span>{{
            status.disk.safe ? "水位正常" : "低水位：紧急清理／暂停采集"
          }}</span>
        </div>
      </div>
      <div class="iteration-layers">
        <span v-for="layer in status.layers" :key="layer.layer"
          >{{ layer.layer }} · {{ layer.files }} 个文件 ·
          {{ bytes(layer.bytes) }}</span
        ><span>L2 元数据 {{ bytes(status.usage.metadata_bytes) }}</span
        ><span>L3 聚合与告警 {{ bytes(status.usage.aggregate_bytes) }}</span
        ><span>其中异常保护 {{ bytes(status.usage.protected_bytes) }}</span
        ><span>待完成文件操作 {{ status.pending_operations }}</span>
      </div>
      <p class="muted">
        <template
          v-if="
            status.usage.metadata_accounting ===
            'database_active_page_upper_bound'
          "
          >当前 SQLite 以整库活跃页面作为 L2／L3
          的保守上界，两项不可相加，原包另计。</template
        >
        磁盘剩余低于 15% 或 1 GiB
        时进入紧急清理。清理后仍有压力则暂停持续采集，恢复条件满足后手动恢复。
      </p>
      <form class="iteration-form" @submit.prevent="save">
        <label
          >原包配额（MiB，上限 5,120）<input
            aria-label="原包配额 MiB"
            type="number"
            min="1"
            max="5120"
            step="1"
            :value="form.raw_quota_bytes / 1048576"
            @input="
              form.raw_quota_bytes =
                Number(($event.target as HTMLInputElement).value) * 1048576
            "
            required
        /></label>
        <label
          >L0 完整原包（小时）<input
            v-model.number="form.full_hours"
            aria-label="完整原包保留小时"
            type="number"
            min="1"
            max="168"
            required
        /></label>
        <label
          >L1 截断原包（天）<input
            v-model.number="form.truncated_days"
            aria-label="截断原包保留天数"
            type="number"
            min="1"
            max="30"
            required
        /></label>
        <label
          >每包截断长度（B）<input
            v-model.number="form.truncate_bytes"
            aria-label="截断长度"
            type="number"
            min="64"
            max="2048"
            required
        /></label>
        <label
          >L2 元数据（天）<input
            v-model.number="form.metadata_days"
            aria-label="元数据保留天数"
            type="number"
            min="1"
            max="90"
            required
        /></label>
        <label
          >元数据配额（MiB）<input
            aria-label="元数据配额 MiB"
            type="number"
            min="1"
            max="2048"
            :value="form.metadata_quota_bytes / 1048576"
            @input="
              form.metadata_quota_bytes =
                Number(($event.target as HTMLInputElement).value) * 1048576
            "
            required
        /></label>
        <label
          >L3 秒级（天）<input
            v-model.number="form.seconds_days"
            aria-label="秒级保留天数"
            type="number"
            min="1"
            max="30"
            required
        /></label>
        <label
          >L3 分钟级（天）<input
            v-model.number="form.minutes_days"
            aria-label="分钟级保留天数"
            type="number"
            min="1"
            max="90"
            required
        /></label>
        <label
          >L3 小时级（天）<input
            v-model.number="form.hours_days"
            aria-label="小时级保留天数"
            type="number"
            min="1"
            max="365"
            required
        /></label>
        <div class="iteration-form-actions">
          <button class="button primary" :disabled="busy">保存策略</button
          ><span class="muted"
            >最近清理 {{ date(status.last_cleanup) }} ·
            {{ status.last_error || "无文件操作错误" }}</span
          >
        </div>
      </form>
      <h3>最近回收记录</h3>
      <ul class="iteration-events">
        <li v-for="event in status.events" :key="event.id">
          {{ date(new Date(event.created_at * 1000).toISOString()) }} ·
          {{ event.reason }} · {{ event.message }}
        </li>
        <li v-if="!status.events.length">暂无回收记录</li>
      </ul>
    </template>
    <p v-else class="empty-state">正在读取存储策略…</p>
  </section>
</template>
