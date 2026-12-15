<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from "vue";
import {
  request,
  APIError,
  bytes,
  date,
  type CaptureOptions,
  type Page,
  type TrafficPoint,
} from "../api";
import LiveTrafficChart from "./LiveTrafficChart.vue";
function capacityCount(counters: Record<string, number>, suffix: string) {
  return Object.entries(counters).reduce((total, [key, value]) =>
    key.endsWith("." + suffix) ? total + value : total, 0);
}
const recoveryBlockers: Record<string, string> = {
  pending_segments: "等待采集尾段排空", disk_watermark: "等待磁盘安全水位恢复",
  raw_budget: "原包与预留预算不足", metadata_headroom: "等待 L2 校准或释放空间",
  metadata_demand_exceeds_quota: "分段预计需求超过当前 L2 配额",
};
const props = defineProps<{ apiPrefix: string }>();
const emit = defineEmits<{
  openCapture: [captureId: string];
  openMonitor: [jobId: string];
  deploy: [];
}>();
interface Timing {
  samples: number;
  latest_ms: number;
  average_ms: number;
  p95_ms: number;
  p99_ms?: number;
  max_ms?: number;
  over_period?: number;
}
interface Job {
  data_version?: number;
  lost_segments?: number;
  failed_segments?: number;
  queue_pauses?: number;
  performance?: {
    stages: Record<string, Timing>;
    background: Record<string, Timing>;
    segments: number;
    segment_seconds?: number;
    processing?: Timing | null;
    capacity_counters?: Record<string, number>;
    slow_operations?: {
      at: string;
      scope: "segment" | "background";
      stage: string;
      duration_ms: number;
      sequence: number | null;
      segment_id?: string;
      pending_at_finish?: number;
    }[];
    packets_per_second: number | null;
    bytes_per_second: number | null;
  };
  recovery_policy: { on_restart?: boolean; on_pressure?: boolean };
  resume_attempts: number;
  next_resume_at: string | null;
  recovery_blocker?: string | null;
  recovery_metadata_target?: number | null;
  recovery_reclaim?: { state: string; next_attempt_at: string; released_bytes: number } | null;
  interface?: string;
  profile?: string;
  source_label?: string;
  job_id: string;
  status: string;
  pause_reason: string | null;
  processed_segments: number;
  processed_packets: number;
  processed_bytes: number;
  pending_segments: number;
  process_starts: number;
  latest_closed_at: string | null;
  latest_analyzed_at: string | null;
  lag_seconds: number | null;
  tool_statistics: {
    run_id?: string;
    process_exited_at?: string;
    coverage_ended_at?: string;
    drained_at?: string;
    drain_ms?: number;
    resume_gap_ms?: number;
    unregistered_at_stop?: number;
    pending_at_stop?: number;
    heartbeat_retries?: number;
    available: boolean;
    received: number | null;
    dropped: number | null;
  } | null;
  events: {
    id: number;
    kind: string;
    message: string;
    started_at: number;
    ended_at: number | null;
  }[];
}
interface Segment {
  id: string;
  sequence: number;
  capture_id: string | null;
  status: string;
  packet_count: number;
  byte_count: number;
  error: string | null;
}
type JobListItem = Pick<Job, "job_id" | "status" | "source_label">;
const options = ref<CaptureOptions | null>(null),
  jobs = ref<JobListItem[]>([]),
  job = ref<Job | null>(null),
  selected = ref(""),
  segments = ref<Segment[]>([]),
  points = ref<TrafficPoint[]>([]),
  error = ref(""),
  busy = ref(false),
  loading = ref(true),
  manualRefresh = ref(false),
  metric = ref<"packets" | "bytes">("packets"),
  interval = ref(1);
const form = reactive({
  interface: "",
  profile: "all",
  local_ips: "",
  source_label: "",
  recover_on_restart: false,
  recover_on_pressure: false,
});
const active = computed(() =>
  jobs.value.some((j) =>
    ["queued", "running", "paused", "stopping"].includes(j.status),
  ),
);
const timings = computed(() => {
  const performance = job.value?.performance;
  const rows: Record<string, Timing> = {};
  if (performance?.processing) rows.processing = performance.processing;
  Object.assign(rows, performance?.stages);
  for (const [stage, value] of Object.entries(performance?.background ?? {})) {
    rows[stage === "capacity_dbstat" ? "background_dbstat" : stage] = value;
  }
  return rows;
});
const states: Record<string, string> = {
  queued: "等待启动",
  running: "持续采集中",
  paused: "已暂停",
  stopping: "正在结束并解析尾段",
  completed: "已停止",
  interrupted: "采集已中断",
};
const reasons: Record<string, string> = {
  pending_recovery: "存在待恢复分段，请先重启服务完成恢复",
  user_pause: "用户暂停",
  storage_pressure: "原包配额不足",
  disk_watermark: "磁盘水位不足",
  queue_pressure: "解析队列已满",
  process_exit: "采集进程退出",
  process_failed: "采集进程失败",
  coverage_write_busy: "写库持续繁忙，已暂停采集",
  coverage_failed: "采集覆盖边界未能确认",
  finalization_failed: "停采清算写入失败，正在等待恢复",
  notification_failed: "分段关闭通知处理失败",
  analysis_failed: "分段解析失败",
  segment_failed: "分段处理失败",
  service_restart: "服务重启",
  segment_missing: "分段缺失",
  metadata_pressure: "逐包元数据配额不足",
};
const stageNames: Record<string, string> = {
  receive: "文件接收", queued: "排队", decode: "解码", stage: "暂存",
  capacity: "容量检查", prepare: "发布准备", lock_wait: "写锁等待",
  capacity_precheck: "容量预检", capacity_page_count: "页面计数",
  capacity_reclaim_wait: "回收等待", capacity_dbstat: "入库 dbstat 扫描",
  background_dbstat: "后台 L2 dbstat 扫描",
  capacity_transaction_check: "事务内硬配额校验", capacity_reclaim_delete: "后台 L2 批次删除",
  capacity_recheck: "回收复核", lock_hold: "写锁持有（含回滚）",
  retirement_lock_wait: "后台回收权等待",
  l2_calibration: "L2 账本校准", l3_sample: "后台 L3 统计",
  processing: "分段解析与发布",
  insert: "入库", aggregate: "聚合与告警", commit: "提交",
  compress: "后台压缩", truncate: "后台截断", maintenance: "存储维护",
};
let disposed = false,
  timer: ReturnType<typeof setInterval> | undefined;
let generation = 0, polling = false, lastList = 0;
let rendered: { id: string; version?: number; interval: number } | undefined;
let attempt: Record<string, unknown> | null = null;
async function refresh(automatic = false) {
  if (disposed || !props.apiPrefix || (automatic && (polling || busy.value))) return;
  const currentGeneration = ++generation;
  const current = () => !disposed && currentGeneration === generation;
  polling = true;
  manualRefresh.value = !automatic;
  try {
    if (!automatic || Date.now() - lastList > 15000) {
      const data = await request<Page<JobListItem>>(props.apiPrefix + "/monitor/jobs");
      if (!current()) return;
      jobs.value = data.items;
      lastList = Date.now();
      if (!selected.value) selected.value = data.items[0]?.job_id || "";
    }
    const id = selected.value;
    if (id) {
      const root = props.apiPrefix + "/monitor/jobs/" + id;
      const summary = await request<Job>(root);
      if (!current() || selected.value !== id) return;
      job.value = summary;
      jobs.value = jobs.value.map((item) => item.job_id === id ? summary : item);
      error.value = "";
      const grain = interval.value;
      if (automatic && summary.data_version !== undefined && rendered?.id === id &&
          rendered.version === summary.data_version && rendered.interval === grain) return;
      const [stream, page] = await Promise.all([
        request<{ items: TrafficPoint[] }>(
          root + "/traffic?interval_seconds=" + grain,
        ),
        request<Page<Segment>>(root + "/segments"),
      ]);
      if (current() && selected.value === id && interval.value === grain) {
        points.value = stream.items;
        segments.value = page.items;
        rendered = { id, version: summary.data_version, interval: grain };
      }
    }
    if (current()) error.value = "";
  } catch (e) {
    if (current())
      error.value = e instanceof Error ? e.message : "读取监控失败";
  } finally {
    if (current()) {
      polling = false;
      loading.value = false;
      manualRefresh.value = false;
    }
  }
}
async function start() {
  busy.value = true;
  error.value = "";
  try {
    attempt ||= {
      request_id: crypto.randomUUID(),
      ...form,
      local_ips: form.local_ips.split(/[,，\s]+/).filter(Boolean),
    };
    const data = await request<Job>(props.apiPrefix + "/monitor/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(attempt),
    });
    attempt = null;
    if (!disposed) {
      selected.value = data.job_id;
      job.value = data;
      await refresh();
    }
  } catch (e) {
    if (e instanceof APIError && e.status >= 400 && e.status < 500)
      attempt = null;
    error.value = e instanceof Error ? e.message : "启动失败";
  } finally {
    busy.value = false;
  }
}
async function action(name: string) {
  if (!job.value) return;
  busy.value = true;
  error.value = "";
  try {
    await request(
      props.apiPrefix + "/monitor/jobs/" + job.value.job_id + "/" + name,
      { method: "POST" },
    );
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "操作失败";
  } finally {
    busy.value = false;
  }
}
async function choose() {
  job.value = null;
  segments.value = [];
  points.value = [];
  await refresh();
}
async function setRecovery(key: "on_restart" | "on_pressure", value: boolean) {
  if (!job.value) return;
  busy.value = true;
  error.value = "";
  try {
    await request(
      props.apiPrefix + "/monitor/jobs/" + job.value.job_id + "/recovery",
      {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...job.value.recovery_policy, [key]: value }),
      },
    );
    await refresh();
  } catch (e) {
    error.value = e instanceof Error ? e.message : "保存恢复策略失败";
  } finally {
    busy.value = false;
  }
}
onMounted(async () => {
  if (!props.apiPrefix) return;
  try {
    options.value = await request<CaptureOptions>(
      props.apiPrefix + "/capture/interfaces",
    );
    form.interface = options.value.items[0]?.name || "";
    form.profile = options.value.profiles[0]?.name || "all";
    form.local_ips = options.value.items[0]?.addresses.join(", ") || "";
  } catch (e) {
    error.value = e instanceof Error ? e.message : "无法读取网卡";
  }
  await refresh();
  if (!disposed) timer = setInterval(() => void refresh(true), 2000);
});
onUnmounted(() => {
  disposed = true;
  clearInterval(timer);
});
</script>
<template>
  <section class="panel iteration-panel" aria-label="持续监控">
    <div class="panel-header">
      <div>
        <h2>持续监控</h2>
        <p v-if="apiPrefix">每 2 秒检查采集状态和新数据。</p>
      </div>
      <button v-if="apiPrefix" class="button small" @click="refresh()">刷新监控</button>
    </div>
    <div v-if="!apiPrefix" class="empty-state">
      <p>暂无具备采集能力的 Agent。</p>
      <button class="button primary" @click="emit('deploy')">部署或检查 Agent</button>
    </div>
    <p v-else-if="loading || manualRefresh" role="status">
      {{ loading ? "正在加载监控…" : "正在查询…" }}
    </p>
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
    <form v-if="options" class="iteration-form" @submit.prevent="start">
      <label
        >采集网卡<select
          v-model="form.interface"
          aria-label="监控网卡"
          :disabled="active"
        >
          <option
            v-for="item in options.items"
            :key="item.name"
            :value="item.name"
          >
            {{ item.description }}
          </option>
        </select></label
      >
      <label
        >采集预设<select
          v-model="form.profile"
          aria-label="监控预设"
          :disabled="active"
        >
          <option
            v-for="profile in options.profiles"
            :key="profile.name"
            :value="profile.name"
          >
            {{ profile.name }}
          </option>
        </select></label
      >
      <label
        >本地 IP<input
          v-model="form.local_ips"
          aria-label="监控本地 IP"
          :disabled="active" /></label
      ><label
        >来源名称<input
          v-model="form.source_label"
          aria-label="监控来源名称"
          maxlength="120"
          :disabled="active"
      /></label>
      <div class="iteration-form-actions">
        <label
          ><input
            v-model="form.recover_on_restart"
            type="checkbox"
            :disabled="active"
          />服务重启后自动恢复</label
        >
        <label
          ><input
            v-model="form.recover_on_pressure"
            type="checkbox"
            :disabled="active"
          />压力解除后自动恢复</label
        >
        <button
          class="button primary"
          :disabled="busy || active || !form.interface"
        >
          {{ attempt ? "重试启动" : "启动持续监控" }}</button><span
          class="muted"
          >10 秒／16 MiB 先到即轮转；每节点同时一个采集任务。</span
        >
      </div>
    </form>
    <label v-if="jobs.length" class="iteration-job-picker"
      >监控任务<select
        v-model="selected"
        aria-label="监控任务"
        @change="choose"
      >
        <option v-for="item in jobs" :key="item.job_id" :value="item.job_id">
          {{ item.job_id.slice(0, 8) }} ·
          {{ states[item.status] || item.status }}
        </option>
      </select></label
    >
    <template v-if="job">
      <div class="iteration-toolbar" aria-label="自动恢复策略">
        <label
          ><input
            type="checkbox"
            :checked="job.recovery_policy?.on_restart"
            :disabled="busy"
            @change="
              setRecovery(
                'on_restart',
                ($event.target as HTMLInputElement).checked,
              )
            "
          />服务重启后自动恢复</label
        >
        <label
          ><input
            type="checkbox"
            :checked="job.recovery_policy?.on_pressure"
            :disabled="busy"
            @change="
              setRecovery(
                'on_pressure',
                ($event.target as HTMLInputElement).checked,
              )
            "
          />压力解除后自动恢复</label
        >
        <span class="muted"
          >手动暂停或停止后保持停止；连续两次通过恢复水位检查才重试，失败时退避。</span
        >
      </div>
      <div class="iteration-toolbar">
        <button
          class="button primary small"
          @click="emit('openMonitor', job.job_id)"
        >
          打开统一分析工作区</button
        ><span class="muted">跨分段查询会话、报文、协议和告警</span>
      </div>
      <p class="iteration-job-info">
        当前任务 {{ job.source_label || job.job_id.slice(0, 8) }} · 网卡
        {{ job.interface || "—" }} · 预设 {{ job.profile || "—" }}
      </p>
      <div class="iteration-toolbar">
        <strong class="status-pill">{{
          states[job.status] || job.status
        }}</strong><span v-if="job.pause_reason">{{
          reasons[job.pause_reason] || job.pause_reason
        }}</span
        ><button
          v-if="job.status === 'running'"
          class="button small"
          :disabled="busy"
          @click="action('pause')"
        >
          暂停采集</button
        ><button
          v-if="['paused', 'interrupted'].includes(job.status)"
          class="button small"
          :disabled="busy"
          @click="action('resume')"
        >
          恢复采集</button
        ><button
          v-if="
            ['queued', 'running', 'paused', 'interrupted'].includes(job.status)
          "
          class="button small"
          :disabled="busy"
          @click="action('stop')"
        >
          停止监控
        </button>
      </div>
      <div class="iteration-stats">
        <div>
          <small>已解析闭合分段</small
          ><strong
            >{{ job.processed_segments }} 段 ·
            {{ job.processed_packets.toLocaleString() }} 包</strong
          ><span>{{ bytes(job.processed_bytes) }} 原始帧字节</span>
        </div>
        <div>
          <small>待解析分段</small><strong>{{ job.pending_segments }}</strong
          ><span>最后解析 {{ date(job.latest_analyzed_at) }}</span>
        </div>
        <div>
          <small>刷新延迟 / 目标</small
          ><strong
            >{{
              job.lag_seconds === null
                ? "—"
                : job.lag_seconds.toFixed(1) + " 秒"
            }}
            / ≤ 30 秒</strong
          ><span>采集进程已启动 {{ job.process_starts }} 次</span>
        </div>
      </div>
      <p
        v-if="job.lag_seconds !== null && job.lag_seconds > 30"
        class="notice warning"
        role="status"
      >
        解析延迟超过目标，请检查队列和节点资源。
      </p>
      <p v-if="job.status === 'paused' || job.status === 'interrupted'" class="muted">
        <template v-if="job.recovery_blocker">{{ recoveryBlockers[job.recovery_blocker] || job.recovery_blocker }}。</template>
        <template v-if="job.recovery_metadata_target != null && job.recovery_metadata_target >= 0">恢复时 L2 用量上限 {{ bytes(job.recovery_metadata_target) }}。</template>
        <template v-if="job.recovery_reclaim">累计为本次压力恢复释放 {{ bytes(job.recovery_reclaim.released_bytes) }}。{{ job.recovery_reclaim.state === "incomplete" ? "当前回收未满足余量要求。" : "" }}可再次回收时间 {{ date(job.recovery_reclaim.next_attempt_at) }}。</template>
        <template v-if="job.next_resume_at">下一次尝试 {{ date(job.next_resume_at) }}。</template>
      </p>
      <div class="iteration-toolbar">
        <select v-model="metric" aria-label="实时流量指标">
          <option value="packets">包数</option>
          <option value="bytes">原始帧字节数</option></select
        ><select
          v-model.number="interval"
          aria-label="实时曲线粒度"
          @change="refresh()"
        >
          <option :value="1">秒级</option>
          <option :value="60">分钟级</option>
          <option :value="3600">小时级</option></select
        ><span class="muted">正在写入及解析中的分段尚未计入累计值</span>
      </div>
      <LiveTrafficChart
        :points="points"
        :metric="metric"
        :interval="interval"
        :waiting="
          ['queued', 'running', 'stopping'].includes(job.status) ||
          job.pending_segments > 0
        "
      />
      <p class="muted">
        工具实测丢包：{{
          job.tool_statistics?.available
            ? job.tool_statistics.dropped
            : "不可用"
        }}
        · 工具接收数：{{
          job.tool_statistics?.available
            ? job.tool_statistics.received
            : "不可用"
        }}{{ job.tool_statistics?.run_id ? "（本轮采集）" : "（未绑定运行记录）" }}
        · 轮转文件丢失 {{ job.lost_segments ?? "—" }} 段
        · 解析失败 {{ job.failed_segments ?? "—" }} 段
        · 队列压力暂停 {{ job.queue_pauses ?? "—" }} 次
      </p>
      <details v-if="job.performance" class="monitor-performance">
        <summary>分段处理性能（{{ job.performance.segments }} 段）</summary>
        <p v-if="job.tool_statistics?.run_id" class="muted">
          采集进程 {{ job.tool_statistics.run_id.slice(0, 8) }}
          <template v-if="job.tool_statistics.process_exited_at">
            · 退出 {{ date(job.tool_statistics.process_exited_at) }}
            · 停止时待解析 {{ job.tool_statistics.pending_at_stop ?? "—" }} 段
            · 未登记 {{ job.tool_statistics.unregistered_at_stop ?? "—" }} 个文件
            · 排空 {{ job.tool_statistics.drain_ms ?? "—" }} ms
            · 心跳重试 {{ job.tool_statistics.heartbeat_retries ?? 0 }} 次
          </template>
          <template v-if="job.tool_statistics.resume_gap_ms != null">
            · 恢复前缺口 {{ job.tool_statistics.resume_gap_ms }} ms
          </template>
        </p>
        <p v-if="job.performance.packets_per_second !== null" class="muted">
          平均处理速度 {{ job.performance.packets_per_second.toLocaleString() }} 包/秒
          · {{ bytes(job.performance.bytes_per_second ?? 0) }}/秒
        </p>
        <p v-if="job.performance.segment_seconds" class="muted">
          轮转周期 {{ job.performance.segment_seconds }} 秒
          · 解析与发布超周期 {{ job.performance.processing?.over_period ?? 0 }} 段
          · 容量检查包含预检、页面计数、回收等待、入库扫描和配额校验。持锁时间与入库等阶段重叠，不重复累加
        </p>
        <p v-if="job.performance.capacity_counters" class="muted">
          当前进程最近 128 段按任务筛选，后台耗时为节点各阶段最近 128 次。
          节点启动至今累计回收 {{ job.performance.capacity_counters["reclaim.batches"] ?? 0 }} 批，
          释放 {{ bytes(job.performance.capacity_counters["reclaim.released_bytes"] ?? 0) }}。
          其中提前回收 {{ job.performance.capacity_counters["watermark.batches"] ?? 0 }} 批，
          超额回滚 {{ job.performance.capacity_counters["publication.rolled_back"] ?? 0 }} 次。
          预检快速通过 {{ job.performance.capacity_counters["precheck.fast"] ?? 0 }} 次。
          L2 扫描 {{ capacityCount(job.performance.capacity_counters, "l2_scans") }} 次，
          增量追赶 {{ capacityCount(job.performance.capacity_counters, "caught_up") }} 次，
          丢弃 {{ capacityCount(job.performance.capacity_counters, "discarded") }} 次，
          校准异常 {{ capacityCount(job.performance.capacity_counters, "calibration_errors") }} 次。
          L3 扫描 {{ capacityCount(job.performance.capacity_counters, "l3_scans") }} 次。
        </p>
        <div class="table-wrap">
          <table aria-label="阶段耗时">
            <thead>
              <tr>
                <th>阶段</th><th>样本</th><th>最近 (ms)</th><th>平均 (ms)</th>
                <th>P95 (ms)</th><th>P99 (ms)</th><th>Max (ms)</th><th>超周期次数</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(timing, stage) in timings" :key="stage">
                <td>{{ stageNames[stage] ?? stage }}</td>
                <td>{{ timing.samples }}</td>
                <td>{{ timing.latest_ms }}</td>
                <td>{{ timing.average_ms }}</td>
                <td>{{ timing.p95_ms }}</td>
                <td>{{ timing.p99_ms ?? "—" }}</td>
                <td>{{ timing.max_ms ?? "—" }}</td>
                <td>{{ timing.over_period ?? "—" }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <template v-if="job.performance.slow_operations?.length">
          <h3>最近超周期操作</h3>
          <ul class="iteration-events">
            <li v-for="(operation, index) in job.performance.slow_operations" :key="index">
              {{ date(operation.at) }} ·
              {{ operation.scope === "background" ? "节点后台" : "分段 " + operation.sequence }} ·
              {{ operation.scope === "background" && operation.stage === "capacity_dbstat"
                ? stageNames.background_dbstat : stageNames[operation.stage] ?? operation.stage }} · {{ operation.duration_ms }} ms
              <template v-if="operation.segment_id">
                · {{ operation.segment_id.slice(0, 8) }} · 完成时待处理 {{ operation.pending_at_finish }} 段
              </template>
            </li>
          </ul>
        </template>
      </details>
      <h3>最近分段</h3>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>序号</th>
              <th>状态</th>
              <th>包数</th>
              <th>原始帧字节</th>
              <th>结果</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="segment in segments" :key="segment.id">
              <td>{{ segment.sequence }}</td>
              <td>
                {{
                  segment.status === "completed"
                    ? "已解析"
                    : segment.status === "writing"
                      ? "正在采集"
                      : segment.status
                }}
              </td>
              <td>{{ segment.packet_count }}</td>
              <td>{{ bytes(segment.byte_count) }}</td>
              <td>
                <button
                  v-if="segment.capture_id && segment.status === 'completed'"
                  class="text-button"
                  @click="emit('openCapture', segment.capture_id)"
                >
                  查看分段分析</button
                ><span v-else>{{ segment.error || "结果不可用" }}</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <h3>采集中断与缺口</h3>
      <ul class="iteration-events">
        <li v-for="event in job.events" :key="event.id">
          {{ date(new Date(event.started_at * 1000).toISOString()) }} ·
          {{ event.message }}
          {{ event.ended_at ? "（区间已结束）" : "（持续中）" }}
        </li>
        <li v-if="!job.events.length">暂无已知采集缺口</li>
      </ul>
    </template>
  </section>
</template>
