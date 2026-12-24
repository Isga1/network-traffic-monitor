<script setup lang="ts">
import { ref, onMounted } from "vue";
import { request } from "../../api/index";

type Tool = { available: boolean; version: string | null; message: string | null };
type Runtime = {
  version: string; build?: string; system: string; architecture: string; sqlite: string;
  data_dir: string; writable: boolean; tshark: Tool; dumpcap: Tool;
  install_command: string | null; restart_required: boolean;
};
const info = ref<Runtime>();
type Dataset = { state: string; version: string | null; update?: { state: string } };
const geo = ref<Record<string, Dataset>>();
const geoAction = ref("");
const geoLabels: Record<string, string> = { ready: "可用", stale: "旧版可用", unavailable: "未安装或文件无效", disabled: "未配置" };
const busy = ref(false);
const error = ref("");
async function detect() {
  busy.value = true;
  error.value = "";
  try { info.value = await request<Runtime>("/runtime"); await loadGeo(); }
  catch (e) { error.value = e instanceof Error ? e.message : "检测失败"; }
  finally { busy.value = false; }
}
async function loadGeo() { geo.value = await request("/geoip/status"); }
async function updateGeo(kind: string, file?: File) {
  if (geoAction.value) return;
  geoAction.value = kind;
  error.value = "";
  try {
    await request("/geoip/" + kind + (file ? "/import" : "/update"), {
      method: "POST", body: file, signal: AbortSignal.timeout(125000),
    });
  } catch (e) { error.value = e instanceof Error ? e.message : "GeoIP 更新失败"; }
  finally {
    geoAction.value = "";
    try { await loadGeo(); } catch { /* Keep the last dataset status visible. */ }
  }
}
function importGeo(kind: string, event: Event) {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  if (file) void updateGeo(kind, file);
  input.value = "";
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
      <p>v{{ info.version }} <code v-if="info.build" :title="info.build">{{ info.build.slice(0, 12) }}</code> · {{ info.system }} · {{ info.architecture }} · SQLite {{ info.sqlite }}</p>
      <p>数据目录 <code>{{ info.data_dir }}</code> · {{ info.writable ? "可写" : "不可写" }}</p>
      <p>TShark · {{ info.tshark.version || info.tshark.message }}</p>
      <p>dumpcap · {{ info.dumpcap.version || info.dumpcap.message }}</p>
      <div v-if="!info.tshark.available" class="notice warning">
        本地导入和原包解析不可用。可继续管理和分析远程节点。
        <code v-if="info.install_command">{{ info.install_command }}</code>
      </div>
      <p v-if="info.restart_required" role="status">已检测到 TShark，请重启 Panel 服务并刷新页面以启用本地解析。</p>
    </template>
    <details v-if="geo">
      <summary>GeoIP / ASN 数据</summary>
      <div v-for="(dataset, kind) in geo" :key="kind" class="runtime-top">
        <p>{{ kind === "country" ? "国家或地区" : "ASN" }} · {{ geoLabels[dataset.state] || dataset.state }}
          {{ dataset.version ? " · " + dataset.version : "" }}
          {{ dataset.update?.state === "failed" ? " · 上次更新失败" : "" }}
        </p>
        <button type="button" :disabled="!!geoAction || dataset.state === 'disabled'" @click="updateGeo(kind)">从官方源更新</button>
        <label>导入 MMDB <input type="file" accept=".mmdb,.gz" :disabled="!!geoAction || dataset.state === 'disabled'" @change="importGeo(kind, $event)" /></label>
      </div>
      <p><a href="https://db-ip.com">IP Geolocation by DB-IP</a> · CC BY 4.0</p>
    </details>
  </section>
</template>

<style scoped>
.runtime-panel { padding: 16px 20px; margin-bottom: 16px; overflow-wrap: anywhere; }
.runtime-top { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.runtime-top button { color: var(--green); }
.runtime-top input { max-width: 100%; }
.runtime-top label { min-width: 0; }
.runtime-top h2 { font-size: 16px; }
.runtime-panel summary { cursor: pointer; }
.runtime-panel p { margin: 6px 0; font-size: 13px; }
</style>
