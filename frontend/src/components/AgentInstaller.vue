<script setup lang="ts">
import { onUnmounted, ref } from "vue";
import { request, date, type NodeInfo } from "../api";
defineProps<{ nodes: NodeInfo[] }>();
const emit = defineEmits<{ changed: [] }>();
const name = ref(""),
  token = ref(""),
  expires = ref(""),
  error = ref(""),
  notice = ref(""),
  busy = ref(false),
  node = ref("");
async function create() {
  busy.value = true;
  error.value = "";
  token.value = "";
  try {
    const data = await request<{
      enrollment_token: string;
      expires_at: string;
    }>("/enrollments", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: name.value }),
    });
    token.value = data.enrollment_token;
    expires.value = data.expires_at;
  } catch (e) {
    error.value = e instanceof Error ? e.message : "生成失败";
  } finally {
    busy.value = false;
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
onUnmounted(() => {
  token.value = "";
});
</script>
<template>
  <section class="panel iteration-panel" aria-label="Agent 安装与凭据">
    <div class="panel-header">
      <div>
        <h2>Agent 安装与凭据</h2>
        <p>Ubuntu 24.04／26.04 LTS x86_64 · apt · systemd · 低权限服务</p>
      </div>
    </div>
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
    <p v-if="notice" class="notice success" role="status">{{ notice }}</p>
    <form class="iteration-form" @submit.prevent="create">
      <label
        >新安装节点名称<input
          v-model="name"
          aria-label="安装节点名称"
          required
          maxlength="80"
          placeholder="例如：应用服务器"
      /></label>
      <div class="iteration-form-actions">
        <button class="button primary small" :disabled="busy">
          生成一次性注册凭据</button
        ><span class="muted">10 分钟内有效，使用一次即失效。</span>
      </div>
    </form>
    <div v-if="token" class="iteration-events">
      <p>注册凭据（{{ date(expires) }} 到期）：</p>
      <p class="bootstrap-token">{{ token }}</p>
      <button class="text-button" @click="token = ''">隐藏凭据</button>
    </div>
    <p class="muted">
      先审阅安装脚本并核对安装包
      SHA-256，在目标主机运行安装器后交互输入注册凭据。安装说明见项目
      document/p21-installation.md。面板通过 SSH 转发或受信任的 HTTPS
      地址主动访问 Agent。
    </p>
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
        ><span class="muted"
          >面板在后台完成交换和核实，长期 Agent 令牌不会返回浏览器。</span
        >
      </div>
    </form>
  </section>
</template>
