<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { APIError, request, bytes, date, newRequestId, querySignal } from "../../api/index";
const props = defineProps<{ apiPrefix: string }>();
interface Policy {
  raw_quota_bytes: number;
  full_hours: number;
  truncated_days: number;
  truncate_bytes: number;
  metadata_days: number;
  flow_days?: number | null;
  flow_soft_quota_percent?: number;
  metadata_quota_bytes: number;
  seconds_days: number;
  minutes_days: number;
  hours_days: number;
}
interface LayerStatus {
  state: "fresh" | "stale" | "refreshing" | "failed";
  measured_at: string | null;
  exact: boolean | null;
  retry_seconds: number;
  error: { message: string } | null;
}
interface Status {
  policy: Policy;
  usage: {
    used_bytes: number;
    reserved_bytes: number;
    accounted_bytes: number;
    metadata_bytes: number | null;
    flow_bytes?: number | null;
    packet_bytes?: number | null;
    retained_spans?: Record<string, [string | null, string | null, number]>;
    retained_windows?: Record<string, { indexed_seconds: number | null; estimated_seconds: number | null }>;
    metadata_accounting?: string;
    aggregate_bytes: number | null;
    protected_bytes: number;
    database_bytes: number;
  };
  layers: { layer: string; files: number; bytes: number }[];
  disk: {
    free_bytes: number; free_ratio: number; safe: boolean;
    min_free_bytes?: number; resume_free_bytes?: number; resume_safe?: boolean;
  };
  pending_operations: number;
  reclamation?: {
    batches: number; released_bytes: number; bytes_per_second: number | null;
    delete_ms: { p95_ms: number; max_ms: number } | null;
    rollbacks: number; attempts: number; rollback_ratio: number | null;
  };
  capacity?: {
    state: "fresh" | "stale" | "refreshing" | "failed";
    stale: boolean;
    measured_at: string | null;
    layers?: Record<"l2" | "l3", LayerStatus>;
    metadata_live?: boolean;
    metadata_at?: string | null;
    metadata_exact?: boolean | null;
    attempted_at: string | null;
    error: { message: string } | null;
  };
  maintenance?: MaintenanceTask | null;
  watermarks?: { high_bytes: number; low_bytes: number; growth_bytes: number; estimated_seconds: number | null };
  last_cleanup: string | null;
  last_error: string | null;
  events: { id: number; reason: string; message: string; created_at: number }[];
}
interface MaintenanceTask {
  task_id: string;
  state: "queued" | "running" | "completed" | "failed" | "interrupted";
  phase: string;
  capacity_safe: boolean | null;
  cancel_requested?: boolean;
  targeted_cleanup?: boolean;
  cleanup?: { removed: number; skipped: number; released_bytes: number; outcome?: string } | null;
  error: string | null;
}
interface CleanupPreview {
  preview_id: string;
  batches: number;
  oldest: string | null;
  newest: string | null;
  cutoff: string;
  estimated_bytes: number | null;
}
const layer = ref("packets");
const cleanupMode = ref("before");
const cutoff = ref("");
const targetMib = ref(0);
const preview = ref<CleanupPreview>();
const cleanupResult: Record<string, string> = {
  completed: "已清理", cancelled: "已取消，已提交的删除保留", target_reached: "已达到目标用量",
  partial: "仍有批次被占用或符合条件的批次不足，请复查后重试", policy_changed: "策略变化，清理已停止",
  ledger_unknown: "L2 正在校准，请稍后重试", error: "清理失败，请检查日志", interrupted: "服务关闭，清理已停止",
};
const status = ref<Status | null>(null),
  form = ref<Policy | null>(null),
  task = ref<MaintenanceTask | null>(null),
  readError = ref(""),
  error = ref<{ action: "save" | "cleanup"; message: string } | null>(null),
  loading = ref(false),
  busy = ref(false),
  saved = ref("");
const activeTask = computed(() =>
  task.value?.state === "queued" || task.value?.state === "running" ? task.value : null,
);
const capacityLabels = { fresh: "已更新", stale: "数据待更新", refreshing: "统计更新中", failed: "统计更新失败" };
const taskPhases: Record<string, string> = {
  metadata_cleanup: "正在分层清理",
  queued: "等待执行", recovery: "恢复文件操作", raw_retention: "检查原包留存",
  metadata_retention: "检查元数据与聚合留存", capacity: "核对配额与磁盘水位", file_operations: "安排文件转换",
};
function retentionDuration(seconds: number) {
  if (seconds >= 86400) return (seconds / 86400).toFixed(1) + " 天";
  if (seconds >= 3600) return (seconds / 3600).toFixed(1) + " 小时";
  if (seconds >= 60) return (seconds / 60).toFixed(1) + " 分钟";
  return Math.round(seconds) + " 秒";
}
const capacityBytes = (value: number | null) => value === null ? "待统计" : bytes(value);
const root = props.apiPrefix + "/storage";
let timer: ReturnType<typeof setTimeout> | undefined;
let read: AbortController | undefined;
let write: AbortController | undefined;
let cleanupRequestId: string | undefined;
let metadataRequestId: string | undefined;
let failures = 0;
let disposed = false;

function schedule(delay: number) {
  clearTimeout(timer);
  if (!disposed && !busy.value) timer = setTimeout(() => void load(), delay);
}
function applyStatus(data: Status) {
  status.value = data;
  task.value = data.maintenance ?? null;
  if (cleanupRequestId && data.maintenance?.task_id === cleanupRequestId) {
    cleanupRequestId = undefined;
    if (error.value?.action === "cleanup") error.value = null;
  }
  if (metadataRequestId && data.maintenance?.task_id === metadataRequestId) {
    metadataRequestId = undefined;
    preview.value = undefined;
    if (error.value?.action === "cleanup") error.value = null;
  }
  form.value ??= { ...data.policy };
}
async function load() {
  if (read || busy.value || disposed) return;
  clearTimeout(timer);
  const controller = new AbortController();
  read = controller;
  loading.value = true;
  const pending = activeTask.value;
  let delay = 10000;
  const options = { signal: querySignal(controller.signal) };
  try {
    if (pending) {
      const updated = await request<MaintenanceTask>(root + "/maintenance/" + pending.task_id, options);
      if (controller.signal.aborted) return;
      task.value = updated;
      delay = activeTask.value ? 1500 : 0;
    } else {
      const data = await request<Status>(root, options);
      if (controller.signal.aborted) return;
      applyStatus(data);
      if (activeTask.value || data.capacity?.state === "refreshing") delay = 1500;
    }
    failures = 0;
    readError.value = "";
  } catch (e) {
    if (controller.signal.aborted) return;
    readError.value = e instanceof Error ? e.message : "读取存储状态失败";
    failures = Math.min(failures + 1, 4);
    delay = Math.min(60000, 10000 * 2 ** (failures - 1));
    if (pending && e instanceof APIError && e.status === 404) {
      task.value = null;
      delay = 0;
    }
  } finally {
    if (read === controller) {
      read = undefined;
      loading.value = false;
      if (!controller.signal.aborted) schedule(delay);
    }
  }
}
function startWrite() {
  clearTimeout(timer);
  read?.abort();
  read = undefined;
  loading.value = false;
  busy.value = true;
  error.value = null;
  saved.value = "";
  write = new AbortController();
  return write.signal;
}
function endWrite() {
  write = undefined;
  busy.value = false;
  schedule(0);
}
async function save() {
  if (!form.value || busy.value) return;
  const signal = startWrite();
  try {
    const data = await request<Status>(root, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(form.value),
      signal: querySignal(signal),
    });
    if (!signal.aborted) {
      applyStatus(data);
      form.value = { ...data.policy };
      saved.value = "策略已保存，留存维护在后台执行";
    }
  } catch (e) {
    if (!signal.aborted) error.value = { action: "save", message: e instanceof Error ? e.message : "保存失败" };
  } finally {
    endWrite();
  }
}
async function metadataCleanup(action: "preview" | "start" | "cancel") {
  if (busy.value || (action !== "cancel" && activeTask.value)) return;
  const signal = startWrite();
  const json = (body: object) => ({
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body), signal: querySignal(signal),
  });
  try {
    if (action === "preview") {
      preview.value = undefined;
      metadataRequestId = undefined;
      const body = { layer: layer.value, mode: cleanupMode.value,
        before: cleanupMode.value === "before" ? new Date(cutoff.value).toISOString() : undefined,
        target_bytes: cleanupMode.value === "target" ? Math.round(targetMib.value * 1048576) : undefined };
      preview.value = await request<CleanupPreview>(root + "/metadata/preview", json(body));
    } else if (action === "start" && preview.value) {
      metadataRequestId ??= newRequestId();
      task.value = await request<MaintenanceTask>(root + "/maintenance",
        json({ request_id: metadataRequestId, preview_id: preview.value.preview_id }));
      preview.value = undefined;
      metadataRequestId = undefined;
    } else if (action === "cancel" && task.value) {
      task.value = await request<MaintenanceTask>(root + "/maintenance/" + task.value.task_id + "/cancel", json({}));
    }
  } catch (e) {
    if (!signal.aborted) error.value = { action: "cleanup", message: e instanceof Error ? e.message : "分层清理失败" };
  } finally {
    endWrite();
  }
}
async function cleanup() {
  if (busy.value || activeTask.value) return;
  const signal = startWrite();
  cleanupRequestId ??= newRequestId();
  try {
    const data = await request<MaintenanceTask | Status>(root + "/maintenance", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ request_id: cleanupRequestId }),
      signal: querySignal(signal),
    });
    if (signal.aborted) return;
    cleanupRequestId = undefined;
    if ("task_id" in data) task.value = data;
    else applyStatus(data);
  } catch (e) {
    if (!signal.aborted) error.value = { action: "cleanup", message: e instanceof Error ? e.message : "启动清理失败" };
  } finally {
    endWrite();
  }
}
onMounted(() => void load());
onUnmounted(() => {
  disposed = true;
  clearTimeout(timer);
  read?.abort();
  write?.abort();
});
</script>
<template>
  <section class="panel iteration-panel" aria-label="存储策略">
    <div class="panel-header">
      <div>
        <h2>存储策略</h2>
        <p>容量是硬限制，保留时间是清理目标。异常保护也计入原包配额。</p>
      </div>
      <div class="iteration-actions">
        <button class="button small" :disabled="loading || busy" @click="load">刷新状态</button>
        <button class="button small" :disabled="busy || !!activeTask" @click="cleanup">检查并清理</button>
      </div>
    </div>
    <p v-if="readError" class="notice error" role="alert">{{ readError }}</p>
    <p v-if="error" class="notice error" role="alert">{{ error.message }}</p>
    <p v-if="saved" class="notice success" role="status">{{ saved }}</p>
    <p v-if="task" class="notice" :class="{ error: !!task.error }" role="status">
      清理任务 · {{
        task.error || (activeTask ? taskPhases[task.phase] || "正在处理"
          : task.capacity_safe === false ? "已完成，原包配额或磁盘水位仍有压力" : "已完成")
      }}
    </p>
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
          ><strong>{{ capacityBytes(status.usage.metadata_bytes) }}</strong
          ><span>数据库主文件 {{ bytes(status.usage.database_bytes) }}</span>
        </div>
        <div>
          <small>磁盘剩余</small
          ><strong
            >{{ bytes(status.disk.free_bytes) }} ·
            {{ (status.disk.free_ratio * 100).toFixed(1) }}%</strong
          ><span>{{
            !status.disk.safe ? "低水位，紧急清理或暂停采集"
              : status.disk.resume_safe === false ? "高于清理线，尚未达到恢复线" : "水位正常"
          }}</span>
        </div>
      </div>
      <div class="iteration-layers">
        <span v-for="layer in status.layers" :key="layer.layer"
          >{{ layer.layer }} · {{ layer.files }} 个文件 ·
          {{ bytes(layer.bytes) }}</span
        ><span>L2 元数据 {{ capacityBytes(status.usage.metadata_bytes) }}</span
        ><span>L3 聚合与告警 {{ capacityBytes(status.usage.aggregate_bytes) }}</span
        ><span>其中异常保护 {{ bytes(status.usage.protected_bytes) }}</span
        ><span>待完成文件操作 {{ status.pending_operations }}</span>
      </div>
      <div v-if="status.usage.retained_spans" class="iteration-layers">
        <span v-for="(span,key) in status.usage.retained_spans" :key="key">
          {{ key === 'packets' ? '逐包索引' : '会话' }}
          {{ (key === 'packets' ? status.usage.packet_bytes : status.usage.flow_bytes) == null ? '分项未知' :
            bytes((key === 'packets' ? status.usage.packet_bytes : status.usage.flow_bytes)!) }}
          · {{ span[2] }} 批次
          <template v-if="span[0] && span[1]"> · {{date(span[0])}} 至 {{date(span[1])}}</template>
          <template v-if="status.usage.retained_windows?.[key]?.indexed_seconds != null">
            · 可查批次区间合计 {{ retentionDuration(status.usage.retained_windows[key].indexed_seconds!) }}
          </template>
          <template v-if="status.usage.retained_windows?.[key]?.estimated_seconds != null">
            · 按历史平均密度和软配额预计 {{ retentionDuration(status.usage.retained_windows[key].estimated_seconds!) }}
          </template>
        </span>
        <span>跨度可能有缺口。软配额是共享空间的回收偏好，会话仍有逐包引用时不能单独回收。</span>
      </div>
      <p v-if="status.watermarks" class="muted">
        L2 当前高水位 {{ bytes(status.watermarks.high_bytes) }}，低水位 {{ bytes(status.watermarks.low_bytes) }}，
        预测单段增长 {{ bytes(status.watermarks.growth_bytes) }}。
        <template v-if="status.watermarks.estimated_seconds != null">
          按近期净写入速度填满低水位容量约 {{ retentionDuration(status.watermarks.estimated_seconds) }}。
        </template>
      </p>
      <p v-if="status.reclamation" class="muted">
        节点启动以来 L2 回收 {{ status.reclamation.batches }} 批，释放 {{ bytes(status.reclamation.released_bytes) }}。
        <template v-if="status.reclamation.delete_ms">
          删除 P95 {{ status.reclamation.delete_ms.p95_ms }} ms，最长 {{ status.reclamation.delete_ms.max_ms }} ms，
          回收吞吐量 {{ bytes(status.reclamation.bytes_per_second ?? 0) }}/秒。
        </template>
        <template v-if="status.reclamation.rollback_ratio != null">
          超额回滚 {{ status.reclamation.rollbacks }} / {{ status.reclamation.attempts }} 次写入尝试
          （{{ (status.reclamation.rollback_ratio * 100).toFixed(1) }}%）。
        </template>
      </p>
      <div v-if="status.capacity?.layers" class="muted" role="status">
        <p>
          L2 总量 · {{ status.capacity.metadata_live ? "当前账本" : status.capacity.metadata_at ? "上次统计，仅供参考" : "等待校准" }}
          <template v-if="status.capacity.metadata_at">
            · {{ status.capacity.metadata_exact ? "精确页数" : "保守上界" }} · {{ date(status.capacity.metadata_at) }}
          </template>
        </p>
        <p v-for="(layer, key) in status.capacity.layers" :key="key">
          {{ key === "l2" ? "L2 逐包与会话分项" : "L3 聚合与告警" }} · {{ capacityLabels[layer.state] }}
          <template v-if="layer.measured_at">
            · {{ layer.state === "fresh" ? "统计时间" : "显示上次统计" }} {{ date(layer.measured_at) }}
            <template v-if="key === 'l3' && !layer.exact"> · 整库保守上界</template>
          </template>
          <template v-if="layer.error"> · {{ layer.error.message }}</template>
          <template v-if="layer.retry_seconds"> · {{ layer.retry_seconds }} 秒后可重试</template>
        </p>
        <p>分项为同一时刻的快照，持续写入或回收时，合计可能与当前 L2 总量不同。</p>
      </div>
      <p v-else-if="status.capacity" class="muted" role="status">
        容量统计 · {{ capacityLabels[status.capacity.state] }}
        <template v-if="status.capacity.measured_at"> · {{ date(status.capacity.measured_at) }}</template>
        <template v-else-if="status.capacity.state === 'failed' && status.capacity.attempted_at">
          · 上次尝试 {{ date(status.capacity.attempted_at) }}
        </template>
        <template v-if="status.capacity.metadata_at">
          · L2 {{ status.capacity.metadata_exact ? "精确页数" : "保守上界" }}
          {{ date(status.capacity.metadata_at) }}
        </template>
        <template v-if="status.capacity.error"> · {{ status.capacity.error.message }}</template>
      </p>
      <p class="muted">
        <template
          v-if="
            status.usage.metadata_accounting ===
            'database_active_page_upper_bound'
          "
          >当前 SQLite 以整库活跃页面作为 L2／L3
          的保守上界，两项不可相加，原包另计。</template
        >
        <template v-if="status.usage.metadata_accounting === 'l2_allocation_upper_bound'">
          当前 SQLite 以校准时的整库活跃页加后续 L2 页变化作为保守上界，L3 显示整库上界，两项不可相加。
        </template>
        <template v-if="status.disk.min_free_bytes != null && status.disk.resume_free_bytes != null">
          磁盘剩余低于 {{ bytes(status.disk.min_free_bytes) }} 时紧急清理。
          自动恢复至少需要 {{ bytes(status.disk.resume_free_bytes) }} 空闲空间。
        </template>
        <template v-else>该节点在磁盘剩余低于 15% 或 1 GiB 时紧急清理。</template>
        开启压力自动恢复后，待尾段排空且连续两次检查满足磁盘和配额要求，采集会自动恢复。
      </p>
      <details>
        <summary>分层清理 L2</summary>
        <form class="iteration-form" @submit.prevent="metadataCleanup('preview')" @change="preview = undefined">
          <label>清理对象
            <select v-model="layer">
              <option value="packets">L2a 逐包索引</option>
              <option value="flows">L2b 无逐包引用的会话</option>
            </select>
          </label>
          <label>清理范围
            <select v-model="cleanupMode">
              <option value="before">截止时间前</option>
              <option value="target">最早批次优先，直到 L2 总量达到目标</option>
              <option value="all">该层全部合格批次</option>
            </select>
          </label>
          <label v-if="cleanupMode === 'before'">截止时间（本地时间）
            <input v-model="cutoff" type="datetime-local" required />
          </label>
          <label v-if="cleanupMode === 'target'">L2 目标用量（MiB）
            <input v-model.number="targetMib" type="number" min="0" max="2048" step="any" required />
          </label>
          <button :disabled="busy || !!activeTask">预览清理</button>
        </form>
        <div v-if="preview" role="status">
          <p>最多影响 {{ preview.batches }} 批，截止 {{ date(preview.cutoff) }}。</p>
          <p v-if="preview.oldest && preview.newest">数据窗口 {{ date(preview.oldest) }} 至 {{ date(preview.newest) }}</p>
          <p v-if="preview.estimated_bytes != null">按批次平均值粗估最多 {{ bytes(preview.estimated_bytes) }}。实际释放量以回收结果为准。</p>
          <p>删除索引不可撤销。保留原包、聚合、告警及采集记录。释放的页面可在 SQLite 内复用。</p>
          <button type="button" :disabled="busy || !!activeTask || !preview.batches" @click="metadataCleanup('start')">确认清理选定层</button>
        </div>
      </details>
      <p v-if="task?.cleanup" role="status">
        已清理 {{ task.cleanup.removed }} 批，跳过 {{ task.cleanup.skipped }} 批，释放 {{ bytes(task.cleanup.released_bytes) }}。
        {{ task.cleanup.outcome ? cleanupResult[task.cleanup.outcome] : '' }}
      </p>
      <button v-if="activeTask?.targeted_cleanup" type="button" :disabled="busy || activeTask.cancel_requested" @click="metadataCleanup('cancel')">停止后续批次</button>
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
          >L2a 逐包索引（天）<input
            v-model.number="form.metadata_days"
            aria-label="元数据保留天数"
            type="number"
            min="1"
            max="90"
            required
        /></label>
        <label
          v-if="'flow_days' in form"
          >L2b 会话（天）<input
            :value="form.flow_days ?? ''" :placeholder="'跟随逐包 ' + form.metadata_days"
            type="number" :min="form.metadata_days" max="365" aria-label="会话保留天数"
            @input="form.flow_days = Number(($event.target as HTMLInputElement).value) || null"
        /></label>
        <label v-if="'flow_soft_quota_percent' in form">
          L2b 会话软配额（%）
          <input v-model.number="form.flow_soft_quota_percent" type="number" min="5" max="95" required />
        </label>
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
    <p v-else-if="loading" class="empty-state">正在读取存储策略…</p>
  </section>
</template>
