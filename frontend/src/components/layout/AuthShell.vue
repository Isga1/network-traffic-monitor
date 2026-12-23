<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import Icon from "@/components/common/AppIcon.vue";
import GlassBackground from "./GlassBackground.vue";
import ThemeButton from "./ThemeButton.vue";
import { APIError, checkCloudflareChallenge } from "../../api/index";
const ready = ref(false),
  configured = ref(false),
  required = ref(false),
  password = ref(""),
  busy = ref(false),
  error = ref("");
const challenged = ref(false);
function showError(reason: unknown, fallback: string) {
  challenged.value = reason instanceof APIError && reason.code === "CLOUDFLARE_CHALLENGE";
  error.value = reason instanceof Error ? reason.message : fallback;
}
function clearError() {
  challenged.value = false;
  error.value = "";
}
async function check() {
  clearError();
  try {
    const response = await fetch("/api/v1/auth/status");
    checkCloudflareChallenge(response);
    if (!response.ok) throw new Error("无法读取登录状态");
    const status = await response.json();
    configured.value = status.configured;
    if (status.required) {
      const health = await fetch("/api/v1/health");
      checkCloudflareChallenge(health);
      required.value = health.status === 401 || health.status === 503;
    }
    ready.value = true;
  } catch (e) {
    showError(e, "无法连接面板");
  }
}
async function login() {
  busy.value = true;
  clearError();
  try {
    const response = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: password.value }),
    });
    password.value = "";
    checkCloudflareChallenge(response);
    const body = await response.json();
    if (!response.ok) throw new Error(body.error?.message || "登录失败");
    required.value = false;
  } catch (e) {
    showError(e, "登录失败");
  } finally {
    busy.value = false;
  }
}
onMounted(check);
function expired() {
  required.value = true;
  password.value = "";
}
async function logout() {
  await fetch("/api/v1/auth/logout", { method: "POST" });
  expired();
}
onMounted(() => window.addEventListener("monitor-login-required", expired));
onUnmounted(() =>
  window.removeEventListener("monitor-login-required", expired),
);
</script>
<template>
  <GlassBackground />
  <div v-if="ready && !required" class="glass-app-shell">
    <RouterView :authenticated="configured" @logout="logout" />
    <footer class="glass-footer">
      <span><Icon name="pulse" :size="15" />流量观测台 · Glassmorphism</span>
      <span>节点卡片总览 · 深度流量分析 · 后台策略配置</span>
    </footer>
  </div>
  <main v-else class="login-screen">
    <ThemeButton />
    <span v-if="!required && !error" class="spinner" role="status" aria-label="正在连接面板" />
    <form v-else class="login-card panel" @submit.prevent="login">
      <h1>流量观测台</h1>
      <p>{{ required ? "登录后查看节点状态和管理后台" : "连接失败" }}</p>
      <p v-if="error" role="alert" class="notice error">{{ error }}</p>
      <a v-if="challenged" href="/">打开面板首页进行验证</a>
      <template v-if="required"
        ><label
          >管理员密码<input
            v-model="password"
            type="password"
            aria-label="管理员密码"
            autocomplete="current-password"
            required
            maxlength="1024" /></label
        ><button class="button primary" :disabled="busy">登录</button></template
      ><button v-else-if="error" type="button" class="button" @click="check">
        重新连接
      </button>
    </form>
  </main>
</template>
<style scoped>
.glass-app-shell {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}
.glass-footer {
  max-width: var(--page-width);
  width: 100%;
  margin: auto auto 0;
  padding: 20px var(--page-padding) 28px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 13px;
  color: var(--muted);
}
.glass-footer span {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
@media (max-width: 600px) {
  .glass-footer span:last-child { display: none; }
}
.login-screen {
  min-height: 100vh;
  display: grid;
  place-items: center;
  padding: 24px;
}
.login-screen > button {
  position: absolute;
  top: 22px;
  right: 24px;
}
.login-card {
  width: min(420px, 100%);
  padding: 36px;
  display: grid;
  gap: 22px;
}
.login-card label {
  display: grid;
  gap: 10px;
  font-size: 13px;
}
.login-card input {
  padding: 12px;
  border: 1px solid var(--line);
  border-radius: 10px;
  min-width: 0;
}
.login-card h1 {
  font-size: 26px;
}
</style>
