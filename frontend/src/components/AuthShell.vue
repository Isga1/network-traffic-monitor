<script setup lang="ts">
import { onMounted, onUnmounted, ref } from "vue";
import App from "../App.vue";
const ready = ref(false),
  configured = ref(false),
  required = ref(false),
  password = ref(""),
  busy = ref(false),
  error = ref("");
async function check() {
  try {
    const response = await fetch("/api/v1/auth/status");
    if (!response.ok) throw new Error("无法读取登录状态");
    const status = await response.json();
    configured.value = status.configured;
    if (status.required) {
      const health = await fetch("/api/v1/health");
      required.value = health.status === 401 || health.status === 503;
    }
    ready.value = true;
  } catch (e) {
    error.value = e instanceof Error ? e.message : "无法连接面板";
  }
}
async function login() {
  busy.value = true;
  error.value = "";
  try {
    const response = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: password.value }),
    });
    password.value = "";
    const body = await response.json();
    if (!response.ok) throw new Error(body.error?.message || "登录失败");
    required.value = false;
  } catch (e) {
    error.value = e instanceof Error ? e.message : "登录失败";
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
  <App v-if="ready && !required" :authenticated="configured" @logout="logout" />
  <main v-else class="login-screen">
    <form class="login-card panel" @submit.prevent="login">
      <h1>流量观测台</h1>
      <p>登录管理工作空间</p>
      <p v-if="error" role="alert" class="notice error">{{ error }}</p>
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
      ><button v-else type="button" class="button" @click="check">
        重新连接
      </button>
    </form>
  </main>
</template>
<style scoped>
.login-screen {
  min-height: 100vh;
  display: grid;
  place-items: center;
  padding: 24px;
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
  border: 1px solid #ccd8d2;
  border-radius: 6px;
  min-width: 0;
}
.login-card h1 {
  font-size: 26px;
}
</style>
