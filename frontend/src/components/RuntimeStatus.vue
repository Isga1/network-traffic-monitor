<script setup lang="ts">
import { ref, onMounted } from "vue";
import { request } from "../api";

type Tool = { available: boolean; version: string | null; message: string | null };
type Runtime = {
  version: string; system: string; architecture: string; sqlite: string;
  data_dir: string; writable: boolean; tshark: Tool; dumpcap: Tool;
  install_command: string | null; restart_required: boolean;
};
const info = ref<Runtime>();
const busy = ref(false);
const error = ref("");
async function detect() {
  busy.value = true;
  error.value = "";
  try { info.value = await request<Runtime>("/runtime"); }
  catch (e) { error.value = e instanceof Error ? e.message : "检测失败"; }
  finally { busy.value = false; }
}
onMounted(detect);
</script>

<template>
  <section class="panel runtime-panel">
    <div class="runtime-top">
      <h2>Panel 运行环境</h2>
      <button :disabled="busy" @click="detect">{{ busy ? "检测中…" : "重新检测" }}</button>
    </div>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-else-if="info">
      <p>v{{ info.version }} · {{ info.system }} · {{ info.architecture }} · SQLite {{ info.sqlite }}</p>
      <p>数据目录 <code>{{ info.data_dir }}</code> · {{ info.writable ? "可写" : "不可写" }}</p>
      <p>TShark · {{ info.tshark.version || info.tshark.message }}</p>
      <p>dumpcap · {{ info.dumpcap.version || info.dumpcap.message }}</p>
      <div v-if="!info.tshark.available" class="notice warning">
        本地导入和原包解析不可用。可继续管理和分析远程节点。
        <code v-if="info.install_command">{{ info.install_command }}</code>
      </div>
      <p v-if="info.restart_required" role="status">已检测到 TShark，请重启 Panel 服务并刷新页面以启用本地解析。</p>
    </template>
  </section>
</template>

<style scoped>
.runtime-panel { padding: 16px 20px; margin-bottom: 16px; overflow-wrap: anywhere; }
.runtime-top { display: flex; align-items: center; justify-content: space-between; }
.runtime-panel p { margin: 6px 0; font-size: 13px; }
</style>
