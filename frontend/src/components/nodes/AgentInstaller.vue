<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { request, date, type NodeInfo } from "../../api/index";
defineProps<{ nodes: NodeInfo[] }>();
const emit = defineEmits<{ changed: [] }>();
const placement = ref<"local" | "remote">("remote");
const enrollmentId = ref("");
const name = ref(""),
  command = ref(""),
  expires = ref(""),
  error = ref(""),
  notice = ref(""),
  busy = ref(false),
  node = ref("");
const release = ref<{
  version: string;
  source?: string;
  update_command: string | null;
  uninstall_command: string | null;
  local_update_command: string | null;
  local_available: boolean;
  remote_available: boolean;
} | null>(null);
const updateCommand = computed(() => placement.value === "local" ? release.value?.local_update_command : release.value?.update_command);
let timer: ReturnType<typeof setInterval> | undefined;
let disposed = false;
async function create() {
  busy.value = true;
  error.value = "";
  command.value = "";
  try {
    const data = await request<{ install_command: string; expires_at: string; enrollment_id: string }>(
      "/enrollments",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: name.value, transport: "wss", local: placement.value === "local" }),
      },
    );
    enrollmentId.value = data.enrollment_id;
    command.value = data.install_command;
    expires.value = data.expires_at;
  } catch (e) {
    error.value = e instanceof Error ? e.message : "生成失败";
  } finally {
    busy.value = false;
  }
}
async function registration(revoke = false) {
  if (revoke && !window.confirm("撤销该凭据，并清理关联的从未连接节点？")) return;
  try {
    error.value = "";
    const path = "/enrollments/" + enrollmentId.value;
    if (revoke) {
      await request(path, { method: "DELETE" });
      notice.value = "凭据已撤销";
      command.value = enrollmentId.value = "";
      emit("changed");
    } else {
      const result = await request<{ state: string }>(path);
      const states: Record<string, string> = { pending: "尚未兑换", expired: "已过期", enrolled: "已登记，尚未连接",
        connected: "已建立连接", online: "已完成首次上线", removed: "关联节点已删除" };
      notice.value = states[result.state] || "请查看节点列表";
    }
  } catch (e) {
    error.value = e instanceof Error ? e.message : "无法核实注册";
  }
}
async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    notice.value = "命令已复制";
  } catch {
    notice.value = "浏览器无法访问剪贴板，请选中命令复制";
  }
}
async function rotate() {
  busy.value = true;
  error.value = "";
  notice.value = "";
  try {
    await request("/nodes/" + node.value + "/credentials/rotate", {
      method: "POST",
    });
    notice.value = "凭据已轮换并核实节点健康";
    emit("changed");
  } catch (e) {
    error.value = e instanceof Error ? e.message : "轮换失败";
  } finally {
    busy.value = false;
  }
}
onMounted(async () => {
  try {
    release.value = await request("/agent-release");
    if (release.value?.local_available && !release.value.remote_available) placement.value = "local";
  } catch (e) {
    error.value = e instanceof Error ? e.message : "发行版尚未配置";
  }
  if (!disposed) timer = setInterval(() => emit("changed"), 5000);
});
onUnmounted(() => {
  disposed = true;
  command.value = "";
  clearInterval(timer);
});
</script>
<template>
  <section class="panel iteration-panel" aria-label="Agent 安装与凭据">
    <div class="panel-header">
      <div>
        <h2>
          一键安装 Agent <small v-if="release">{{ release.version }}</small>
        </h2>
        <p>Debian 12／13、Ubuntu 22.04／24.04／26.04 · 自动识别 amd64／arm64 · apt · systemd · 主动 WSS 连接</p>
      </div>
    </div>
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice success" role="status">{{ notice }}</p>
    <p v-if="release && !release.remote_available && !release.local_available" class="muted">请配置公网 HTTPS 地址，或使用支持回环监听的原生 Panel。</p>
    <form class="iteration-form" @submit.prevent="create">
      <label>Agent 位置
        <select v-model="placement">
          <option value="local" :disabled="!!release && !release.local_available">Panel 同一主机</option>
          <option value="remote" :disabled="!!release && !release.remote_available">远程主机</option>
        </select>
      </label>
      <label
        >新安装节点名称<input
          v-model="name"
          aria-label="安装节点名称"
          required
          maxlength="80"
          placeholder="例如：应用服务器"
      /></label>
      <div class="iteration-form-actions">
        <button class="button primary small" :disabled="busy || (!!release && !(placement === 'local' ? release.local_available : release.remote_available))">
          生成一键安装命令</button
        ><span class="muted">一次性注册凭据 10 分钟内有效。</span>
      </div>
    </form>
    <div v-if="command" class="iteration-events">
      <p>在目标主机执行完整命令（{{ date(expires) }} 前有效）：</p>
      <textarea
        readonly
        :value="command"
        aria-label="一键安装命令"
        rows="6"
        spellcheck="false"
      /><button class="button small" @click="copy(command)">复制安装命令</button
      ><button class="text-button" @click="command = ''">隐藏命令</button>
      <p class="muted">
        {{ release?.source === 'github' ? '安装脚本从对应 GitHub 标签读取，OneFile 从 GitHub Release 下载。私有仓库需让 sudo 环境中的 gh 有读取权限。' : '系统将下载并校验版本包。' }}
        Agent 自动登记后主动连接 Panel。可用 monitorctl status 或 journalctl -u monitor-agent 查看状态。
      </p>
    </div>
    <div v-if="enrollmentId" class="iteration-toolbar">
      <button type="button" @click="registration()">核实本次注册</button>
      <button type="button" @click="registration(true)">撤销凭据或清理未连接节点</button>
    </div>
    <div class="table-scroll">
      <table aria-label="Agent 安装结果">
        <thead>
          <tr>
            <th>节点</th>
            <th>连接方式</th>
            <th>安装 / 在线状态</th>
            <th>版本</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in nodes" :key="item.node_id">
            <td>{{ item.name }}</td>
            <td>{{ item.transport === "wss" ? "WSS 主动连接" : "HTTP" }}</td>
            <td>
              {{
                item.reachability === "online"
                  ? "已上线"
                  : item.installation_status === "enrolled"
                    ? "已登记，等待连接"
                    : item.reachability === "offline"
                      ? "已离线"
                      : "待核实"
              }}
            </td>
            <td>{{ item.agent_version || "—" }} <small v-if="item.agent_build" :title="item.agent_build">{{ item.agent_build.slice(0, 10) }}</small></td>
          </tr>
        </tbody>
      </table>
    </div>
    <details v-if="release" class="iteration-events">
      <summary>更新与卸载</summary>
      <p>版本更新保留本机数据与节点凭据。</p>
      <textarea v-if="updateCommand"
        readonly
        :value="updateCommand"
        aria-label="Agent 更新命令"
        rows="5"
        spellcheck="false"
      /><button v-if="updateCommand" class="button small" @click="copy(updateCommand)">
        复制更新命令
      </button>
      <p>卸载并保留采集数据：</p>
      <code v-if="release.uninstall_command">{{ release.uninstall_command }}</code
      ><button v-if="release.uninstall_command" class="text-button" @click="copy(release.uninstall_command)">
        复制卸载命令
      </button>
      <p class="muted">
        加 --purge-data --confirm 同时删除目标主机的采集数据；卸载后可在面板删除登记节点。
      </p>
    </details>
    <form class="iteration-form" @submit.prevent="rotate">
      <label
        >轮换已有节点凭据<select
          v-model="node"
          aria-label="轮换凭据节点"
          required
        >
          <option value="" disabled>选择节点</option>
          <option
            v-for="item in nodes"
            :key="item.node_id"
            :value="item.node_id"
          >
            {{ item.name }}
          </option>
        </select></label
      >
      <div class="iteration-form-actions">
        <button class="button small" :disabled="busy || !node">
          轮换并验证凭据</button
        ><span class="muted">长期机器凭据由后台交换，浏览器不会收到。</span>
      </div>
    </form>
  </section>
</template>
<style scoped>
textarea {
  display: block;
  width: 100%;
  resize: vertical;
  min-height: 90px;
  padding: 12px;
  margin: 12px 0;
  border: 1px solid var(--line);
  border-radius: 8px;
  font: 12px/1.6 monospace;
  word-break: break-all;
}
summary {
  cursor: pointer;
}
small {
  font-size: 12px;
  font-weight: 400;
}
</style>
