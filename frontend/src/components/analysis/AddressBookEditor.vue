<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from "vue";
import { query, request, type AddressNote, type Trust } from "../../api/index";
const props = defineProps<{ address: string; nodeId: string; nodeName: string }>();
const emit = defineEmits<{ close: []; saved: [] }>();
const modal = ref<HTMLDialogElement>();
const form = reactive({ address: props.address, note: "", labels: "", trust: "neutral" as Trust });
const local = ref(!!props.nodeId);
const snapshots = ref<{ global: AddressNote | null; node: AddressNote | null }>();
const entry = computed(() => snapshots.value?.[local.value ? "node" : "global"] ?? null);
const busy = ref(false);
const loading = ref(false);
const error = ref("");
let turn = 0;
function fill() {
  Object.assign(form, { note: entry.value?.note || "", labels: entry.value?.labels.join(", ") || "", trust: entry.value?.trust || "neutral" });
}
watch(local, fill);
async function load() {
  if (!form.address.trim()) return;
  const current = ++turn;
  loading.value = true;
  error.value = "";
  try {
    const result = await request<{ global: AddressNote | null; node: AddressNote | null }>(
      "/address-book" + query({ address: form.address.trim(), node_id: props.nodeId }),
    );
    if (turn !== current) return;
    snapshots.value = result;
    fill();
  } catch (reason) {
    if (turn === current) error.value = reason instanceof Error ? reason.message : "无法读取地址簿";
  } finally {
    if (turn === current) loading.value = false;
  }
}
async function write(remove = false) {
  busy.value = true;
  turn++;
  error.value = "";
  const address = form.address.trim();
  const node = local.value ? props.nodeId : "";
  try {
    if (remove) {
      await request("/address-book" + query({ address, node_id: node }), { method: "DELETE" });
    } else {
      await request("/address-book", {
        method: "PUT", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ address, node_id: node || null, note: form.note,
          labels: form.labels.split(/[,，]/).map((label) => label.trim()).filter(Boolean), trust: form.trust }),
      });
    }
    emit("saved");
    emit("close");
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : "地址簿更新失败";
  } finally {
    busy.value = false;
  }
}
onMounted(() => { modal.value?.showModal(); void load(); });
</script>
<template>
  <dialog ref="modal" class="panel address-dialog" aria-labelledby="address-book-title" @cancel.prevent="emit('close')">
    <form @submit.prevent="write()">
      <h2 id="address-book-title">IP 地址簿</h2>
      <label>IP 地址 <input v-model="form.address" required maxlength="45" @change="load" /></label>
      <label>适用范围 <select v-model="local">
        <option :value="false">全局</option><option v-if="nodeId" :value="true">{{ nodeName }}</option>
      </select></label>
      <p v-if="local && !entry && snapshots?.global" class="muted">当前继承全局备注。保存后此节点优先使用节点备注。</p>
      <label>备注 <textarea v-model="form.note" maxlength="500" rows="3" :disabled="loading" /></label>
      <label>标签（逗号分隔） <input v-model="form.labels" maxlength="200" /></label>
      <label>信任标记 <select v-model="form.trust">
        <option value="neutral">普通</option><option value="trusted">信任</option><option value="watch">关注</option>
      </select></label>
      <p class="muted">标记用于分析显示和筛选。</p>
      <p v-if="error" class="notice error" role="alert">{{ error }}</p>
      <div class="inline-actions">
        <button type="button" class="button" @click="emit('close')">关闭</button>
        <button v-if="entry" type="button" class="button danger-text" :disabled="busy" @click="write(true)">移除此备注</button>
        <button type="submit" class="button primary" :disabled="busy || loading">保存备注</button>
      </div>
    </form>
  </dialog>
</template>
<style scoped>
.address-dialog { width: min(480px, calc(100vw - 32px)); padding: 20px; color: inherit; }
.address-dialog::backdrop { background: #1326218c; }
.address-dialog form, .address-dialog label { display: grid; gap: 8px; }
.address-dialog form { gap: 13px; }
.address-dialog textarea { font: inherit; box-sizing: border-box; width: 100%; padding: 8px; }
</style>
