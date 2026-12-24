<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from "vue";
import Icon from "../common/AppIcon.vue";
import {
  request,
  query,
  bytes,
  date,
  captureStates,
  nodeStates,
  APIError,
  type NodeInfo,
  type CaptureOptions,
  type CaptureJob,
  type Page,
} from "../../api/index";
import LocalIpPicker from "../analysis/LocalIpPicker.vue";
import { localIpPayload, localIpReason, type LocalIpMode } from "../../local-addresses";
const props = defineProps<{ initialNode?: string }>();
const emit = defineEmits<{
  nodesChanged: [nodes: NodeInfo[]];
  openCapture: [captureId: string, nodeId: string];
}>();
const nodes = ref<NodeInfo[]>([]),
  selected = ref(""),
  error = ref(""),
  busy = ref(false),
  saveBusy = ref(false);
const nodeForm = reactive({ name: "", base_url: "", token: "" }),
  editingTransport = ref<"http" | "wss">("http"),
  editing = ref(""),
  showForm = ref(false);
const options = ref<CaptureOptions | null>(null),
  jobs = ref<Page<CaptureJob>>({ items: [], total: 0, limit: 10, offset: 0 });
const form = reactive({
  interface: "",
  profile: "all",
  duration_seconds: 60,
  local_ips: "",
  source_label: "",
});
const ipMode = ref<LocalIpMode>("auto");
const selectedInterface = computed(() => options.value?.items.find((item) => item.name === form.interface));
const actionBusy = ref(false),
  loadingOptions = ref(false);
const currentNode = computed(() =>
  nodes.value.find((node) => node.node_id === selected.value),
);
const active = computed(() =>
  jobs.value.items.some((job) =>
    ["queued", "capturing", "analyzing"].includes(job.status),
  ),
);
let version = 0,
  disposed = false,
  poll: ReturnType<typeof setInterval> | undefined,
  trackedJob = "";
const attempts = ref<Record<string, Record<string, unknown>>>({});
function persistAttempts() {
  try {
    sessionStorage.setItem(
      "monitor.capture.attempts",
      JSON.stringify(attempts.value),
    );
  } catch {
    /* retain in-memory retry if browser storage is disabled */
  }
}
try {
  const saved = JSON.parse(
    sessionStorage.getItem("monitor.capture.attempts") || "{}",
  );
  if (saved && typeof saved === "object" && !Array.isArray(saved))
    attempts.value = saved;
  const old = JSON.parse(
    sessionStorage.getItem("monitor.capture.attempt") || "null",
  );
  if (old?.nodeId && old.body) {
    attempts.value[old.nodeId] = old.body;
    persistAttempts();
    sessionStorage.removeItem("monitor.capture.attempt");
  }
} catch {
  /* ignore invalid session data */
}
const message = (reason: unknown) =>
  reason instanceof Error ? reason.message : "节点操作失败";
const path = (suffix: string, nodeId = selected.value) =>
  `/nodes/${nodeId}${suffix}`;
async function refreshNodes() {
  busy.value = true;
  try {
    const data = await request<{ items: NodeInfo[] }>("/nodes");
    if (disposed) return;
    nodes.value = data.items;
    emit("nodesChanged", data.items);
    if (!selected.value && data.items[0]) {
      const initial = data.items.find(node => node.node_id === props.initialNode);
      await select((initial ?? data.items[0]).node_id);
    }
  } catch (reason) {
    error.value = message(reason);
  } finally {
    busy.value = false;
  }
}
async function loadJobs(offset = jobs.value.offset) {
  if (!selected.value) return;
  const id = selected.value,
    data = await request<Page<CaptureJob>>(
      path(`/capture/jobs${query({ limit: 10, offset })}`, id),
    );
  if (id !== selected.value || disposed) return;
  jobs.value = data;
  if (!trackedJob)
    trackedJob =
      data.items.find((job) =>
        ["queued", "capturing", "analyzing"].includes(job.status),
      )?.job_id || "";
  const finished = data.items.find(
    (job) => job.job_id === trackedJob && job.status === "completed",
  );
  if (finished?.capture_id) {
    trackedJob = "";
    emit("openCapture", finished.capture_id, id);
  }
}
async function select(id: string) {
  const current = ++version;
  selected.value = id;
  options.value = null;
  jobs.value = { items: [], total: 0, limit: 10, offset: 0 };
  trackedJob = "";
  error.value = "";
  loadingOptions.value = true;
  await Promise.allSettled([
    request<CaptureOptions>(path("/capture/interfaces", id))
      .then((data) => {
        if (current !== version) return;
        options.value = data;
        form.interface = data.items[0]?.name || "";
        form.profile = data.profiles[0]?.name || "all";
        form.duration_seconds = Math.min(60, data.limits.duration_seconds);
        ipMode.value = "auto";
        form.local_ips = "";
      })
      .catch((reason) => {
        if (current === version) error.value = message(reason);
      }),
    loadJobs(0).catch((reason) => {
      if (current === version) error.value = message(reason);
    }),
  ]);
  if (current === version) loadingOptions.value = false;
}
function edit(node?: NodeInfo) {
  editingTransport.value = node?.transport || "http";
  editing.value = node?.node_id || "";
  Object.assign(nodeForm, {
    name: node?.name || "",
    base_url: node?.base_url || "",
    token: "",
  });
  showForm.value = true;
}
async function saveNode() {
  saveBusy.value = true;
  error.value = "";
  try {
    const body = {
      name: nodeForm.name,
      ...(editingTransport.value === "http"
        ? {
            base_url: nodeForm.base_url,
            ...(nodeForm.token ? { token: nodeForm.token } : {}),
          }
        : {}),
    };
    const saved = await request<NodeInfo>(
      editing.value ? `/nodes/${editing.value}` : "/nodes",
      {
        method: editing.value ? "PUT" : "POST",
        body: JSON.stringify(body),
        headers: { "Content-Type": "application/json" },
      },
    );
    showForm.value = false;
    nodeForm.token = "";
    await refreshNodes();
    await select(saved.node_id);
  } catch (reason) {
    error.value = message(reason);
  } finally {
    saveBusy.value = false;
  }
}
async function remove(node: NodeInfo) {
  error.value = "";
  try {
    await request(`/nodes/${node.node_id}`, { method: "DELETE" });
    if (selected.value === node.node_id) {
      selected.value = "";
      options.value = null;
      jobs.value.items = [];
      version++;
    }
    await refreshNodes();
  } catch (reason) {
    error.value = message(reason);
  }
}
async function start(retry = false) {
  if (!selected.value || actionBusy.value) return;
  const nodeId = selected.value;
  actionBusy.value = true;
  error.value = "";
  try {
    const body =
      retry && attempts.value[nodeId]
        ? attempts.value[nodeId]
        : {
            request_id: crypto.randomUUID(),
            interface: form.interface,
            profile: form.profile,
            duration_seconds: form.duration_seconds,
            local_ips: localIpPayload(ipMode.value, form.local_ips),
            source_label: form.source_label,
          };
    attempts.value[nodeId] = body;
    persistAttempts();
    const job = await request<CaptureJob>(path("/capture/jobs", nodeId), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    delete attempts.value[nodeId];
    persistAttempts();
    if (nodeId === selected.value) {
      trackedJob = job.job_id;
      await loadJobs(0);
    }
  } catch (reason) {
    if (
      reason instanceof APIError &&
      reason.status >= 400 &&
      reason.status < 500 &&
      reason.status !== 408
    ) {
      delete attempts.value[nodeId];
      persistAttempts();
    }
    if (nodeId === selected.value) error.value = message(reason);
  } finally {
    actionBusy.value = false;
  }
}
async function stop(job: CaptureJob) {
  actionBusy.value = true;
  error.value = "";
  try {
    await request(path(`/capture/jobs/${job.job_id}/stop`), { method: "POST" });
    await loadJobs();
  } catch (reason) {
    error.value = message(reason);
  } finally {
    actionBusy.value = false;
  }
}
let polling = false;
let healthPoll: ReturnType<typeof setInterval> | undefined;
onMounted(async () => {
  await refreshNodes();
  if (disposed) return;
  healthPoll = setInterval(async () => {
    try {
      const data = await request<{ items: NodeInfo[] }>("/nodes?refresh=false");
      if (!disposed) {
        nodes.value = data.items;
        emit("nodesChanged", data.items);
      }
    } catch {
      /* Keep the last known health until the next background update. */
    }
  }, 15000);
  poll = setInterval(async () => {
    if (polling || disposed || !selected.value || !active.value) return;
    polling = true;
    try {
      await loadJobs();
    } catch (reason) {
      error.value = message(reason);
    } finally {
      polling = false;
    }
  }, 1500);
});
onUnmounted(() => {
  disposed = true;
  version++;
  if (poll) clearInterval(poll);
  clearInterval(healthPoll);
});
</script>
<template>
  <div v-if="error" class="notice error" role="alert">
    <span>{{ error }}</span><button class="text-button" @click="refreshNodes">
      刷新节点
    </button>
  </div>
  <section class="panel node-panel">
    <div class="panel-header">
      <div>
        <h2>
          采集节点<span class="count-pill">{{ nodes.length }}</span>
        </h2>
        <p>每个节点独立采集、保存原包与分析结果</p>
      </div>
      <div class="inline-actions">
        <button class="button small" :disabled="busy" @click="refreshNodes">
          <Icon name="refresh" :size="15" />检查状态</button
        ><button class="button primary small" @click="edit()">
          <Icon name="network" :size="15" />登记节点
        </button>
      </div>
    </div>
    <form v-if="showForm" class="node-registration" @submit.prevent="saveNode">
      <h3>{{ editing ? "编辑节点" : "登记节点" }}</h3>
      <label
        >节点名称<input
          v-model="nodeForm.name"
          aria-label="节点名称"
          required
          maxlength="80"
          placeholder="例如：应用服务器" /></label
      ><label v-if="editingTransport === 'http'"
        >Agent 地址<input
          v-model="nodeForm.base_url"
          aria-label="Agent 地址"
          required
          type="url"
          placeholder="https://agent.example.com:8766" /></label
      ><label v-if="editingTransport === 'http'"
        >独立令牌<input
          v-model="nodeForm.token"
          aria-label="节点令牌"
          type="password"
          autocomplete="new-password"
          :required="!editing"
          minlength="24"
          maxlength="512"
          :placeholder="
            editing ? '留空保留现有令牌' : '与 Agent 的 AGENT_TOKEN 一致'
          "
      /></label>
      <div class="registration-actions">
        <span>令牌创建后不回显。本机回环地址支持 HTTP。</span
        ><button
          type="button"
          class="button small"
          @click="
            showForm = false;
            nodeForm.token = '';
          "
        >
          取消</button
        ><button
          type="submit"
          class="button primary small"
          :disabled="saveBusy"
        >
          保存节点
        </button>
      </div>
    </form>
    <div class="node-grid">
      <article
        v-for="node in nodes"
        :key="node.node_id"
        class="node-card"
        :class="{ selected: selected === node.node_id }"
      >
        <button
          class="node-card-select"
          :aria-label="`选择节点 ${node.name}`"
          @click="select(node.node_id)"
        >
          <span class="node-card-title"
            ><Icon name="network" :size="19" /><strong>{{ node.name }}</strong
            ><span
              class="badge"
              :class="node.reachability === 'online' ? 'green' : 'amber'"
              >{{ nodeStates[node.reachability] || node.reachability }}</span
            ></span
          ><span class="node-address">{{
            node.transport === "wss"
              ? "WSS 主动连接 · " + (node.agent_version || "等待上线")
              : node.base_url
          }}</span
          ><span class="node-capability"
            >{{
              node.health?.capture_ready
                ? "采集就绪"
                : node.error ||
                  (node.reachability === "online"
                    ? "采集工具或网卡待检查"
                    : "节点暂不可用")
            }}<small v-if="node.checked_at"
              >{{ date(node.checked_at) }} 检查</small
            ></span
          >
        </button>
        <div class="node-card-actions">
          <button class="text-button" @click="edit(node)">编辑</button
          ><button class="text-button muted" @click="remove(node)">
            移除登记
          </button>
        </div>
      </article>
    </div>
    <div v-if="!nodes.length" class="empty">
      登记 Agent 的管理地址与独立令牌，开始远程采集。
    </div>
  </section>
  <section v-if="selected" class="panel capture-control">
    <div class="panel-header">
      <div>
        <h2>创建采集 · {{ currentNode?.name }}</h2>
        <p>完成采集与解析后，可查看流、曲线、协议字段和捕获字节</p>
      </div>
      <span v-if="active" class="badge amber">该节点有进行中的任务</span>
    </div>
    <div v-if="loadingOptions" class="empty">
      <span class="spinner" /> 正在查询节点网卡…
    </div>
    <form v-else-if="options" class="capture-form" @submit.prevent="start()">
      <label
        >采集网卡<select
          v-model="form.interface"
          aria-label="采集网卡"
          required
        >
          <option
            v-for="item in options.items"
            :key="item.name"
            :value="item.name"
          >
            {{ item.description }}{{ item.loopback ? " · 回环" : "" }}
          </option>
        </select></label
      ><label
        >流量预设<select v-model="form.profile" aria-label="流量预设">
          <option
            v-for="item in options.profiles"
            :key="item.name"
            :value="item.name"
          >
            {{ item.name
            }}{{ item.filter ? " · " + item.filter : " · 全部流量" }}
          </option>
        </select></label
      ><label
        >持续秒数<input
          v-model.number="form.duration_seconds"
          aria-label="持续秒数"
          type="number"
          min="1"
          :max="options.limits.duration_seconds"
          required /></label
      >
      <LocalIpPicker v-model="form.local_ips" v-model:mode="ipMode" :selected-interface="selectedInterface" />
      <label
        >来源标签<input
          v-model="form.source_label"
          aria-label="采集来源标签"
          maxlength="120"
          placeholder="可选，例如日常基线"
      /></label>
      <div class="capture-form-footer">
        <span
          >最长 {{ options.limits.duration_seconds }} 秒 · 文件上限
          {{ bytes(options.limits.max_bytes) }} · 同一节点同时执行一个任务</span
        ><button
          v-if="attempts[selected]"
          type="button"
          class="button"
          :disabled="actionBusy"
          @click="start(true)"
        >
          使用原请求重试</button
        ><button
          class="button primary"
          type="submit"
          :disabled="actionBusy || active || !form.interface"
        >
          <Icon name="pulse" :size="16" />开始采集
        </button>
      </div>
    </form>
    <div v-else class="empty">无法读取该节点的采集选项，请检查节点状态。</div>
  </section>
  <section v-if="selected" class="panel capture-jobs">
    <div class="panel-header">
      <div>
        <h2>采集任务 · {{ currentNode?.name }}</h2>
        <p>采集期间仅显示任务状态，原始数据在节点本地保存</p>
      </div>
      <button
        class="button small"
        @click="loadJobs().catch((reason) => (error = message(reason)))"
      >
        <Icon name="refresh" :size="15" />刷新任务
      </button>
    </div>
    <div class="table-scroll">
      <table>
        <thead>
          <tr>
            <th>任务 / 请求 ID</th>
            <th>预设 / 时长</th>
            <th>状态</th>
            <th>创建时间</th>
            <th>操作 / 结果</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="job in jobs.items" :key="job.job_id">
            <td>
              <strong :title="job.job_id">{{
                job.job_id.slice(0, 8)
              }}</strong><small :title="job.request_id"
                >请求 {{ job.request_id.slice(0, 8) }}</small
              >
            </td>
            <td>
              {{ job.profile
              }}<small
                >{{ job.duration_seconds }} 秒 ·
                {{ job.source_label || "未设置标签" }}</small
              >
              <small v-if="job.local_ip_status || job.local_ips?.length">
                {{ job.local_ips?.join("、") || localIpReason(job.local_ip_status?.reason) }}
              </small>
            </td>
            <td>
              <span
                class="badge"
                :class="
                  job.status === 'completed'
                    ? 'green'
                    : job.status === 'failed'
                      ? 'red'
                      : 'amber'
                "
                >{{
                  job.stop_requested && job.status === "capturing"
                    ? "正在停止"
                    : captureStates[job.status]
                }}</span><small v-if="job.result_deleted">分析结果已删除</small
              ><small v-if="job.end_reason === 'stopped'"
                >手动停止后完成解析</small
              >
            </td>
            <td>{{ date(job.created_at) }}</td>
            <td>
              <button
                v-if="job.status === 'queued' || job.status === 'capturing'"
                class="button small"
                :disabled="actionBusy || job.stop_requested"
                @click="stop(job)"
              >
                {{
                  job.status === "queued" ? "取消任务" : "停止采集"
                }}</button><button
                v-else-if="job.capture_id"
                class="text-button"
                @click="emit('openCapture', job.capture_id, selected)"
              >
                查看分析<Icon name="arrow" :size="14" /></button
              ><span v-else-if="job.error" class="job-error">{{
                job.error.message
              }}</span
              ><span v-else class="muted">{{
                job.status === "analyzing" ? "正在建立分析结果" : "—"
              }}</span>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-if="!jobs.items.length" class="empty">该节点暂无采集任务。</div>
    </div>
    <div class="table-footer">
      <span>共 {{ jobs.total }} 个任务</span>
      <div class="pagination">
        <button
          :disabled="jobs.offset === 0"
          aria-label="上一页采集任务"
          @click="
            loadJobs(jobs.offset - jobs.limit).catch(
              (reason) => (error = message(reason)),
            )
          "
        >
          ‹</button
        ><span
          >{{ Math.floor(jobs.offset / jobs.limit) + 1 }} /
          {{ Math.max(1, Math.ceil(jobs.total / jobs.limit)) }}</span
        ><button
          :disabled="jobs.offset + jobs.limit >= jobs.total"
          aria-label="下一页采集任务"
          @click="
            loadJobs(jobs.offset + jobs.limit).catch(
              (reason) => (error = message(reason)),
            )
          "
        >
          ›
        </button>
      </div>
    </div>
  </section>
</template>
