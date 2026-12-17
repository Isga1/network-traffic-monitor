<script setup lang="ts">
import { nextTick, onMounted, ref } from "vue";
import Icon from "../common/AppIcon.vue";
import { request, type Capture } from "../../api/index";
import type { BatchResult } from "../../batch-files";
const props = defineProps<{
  captures: Pick<Capture, "capture_id" | "filename" | "alert_count">[];
  batch: boolean;
  apiPrefix: string;
  sourceName: string;
  mode: "raw" | "batch";
}>();
const emit = defineEmits<{ close: []; removed: [mode: "raw" | "batch", items?: BatchResult[]] }>();
const dialog = ref<HTMLDialogElement | null>(null),
  busy = ref(false),
  error = ref("");
onMounted(async () => {
  await nextTick();
  dialog.value?.showModal();
});
async function confirm() {
  busy.value = true;
  error.value = "";
  try {
    const root = `${props.apiPrefix}/captures`;
    if (props.batch) {
      const result = await request<{ mode: "raw" | "batch"; items: BatchResult[] }>(`${root}/batch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: props.mode, capture_ids: props.captures.map((capture) => capture.capture_id) }),
        signal: AbortSignal.timeout(60000),
      });
      emit("removed", result.mode, result.items);
    } else {
      const id = props.captures[0]?.capture_id;
      const result = await request<{ mode: "raw" | "batch" }>(
        `${root}/${id}${props.mode === "raw" ? "/raw" : ""}`, { method: "DELETE" },
      );
      emit("removed", result.mode);
    }
  } catch (reason) {
    error.value = reason instanceof Error ? reason.message : "清理失败，请重试";
  } finally {
    busy.value = false;
  }
}
</script>
<template>
  <dialog
    ref="dialog"
    class="removal-dialog"
    aria-labelledby="removal-title"
    @cancel.prevent="!busy && emit('close')"
  >
    <form @submit.prevent="confirm">
      <div class="panel-header">
        <h2 id="removal-title">
          {{ mode === "raw" ? "确认清理原包" : "确认删除整个批次" }}<template v-if="batch"> · {{ captures.length }} 项</template>
        </h2>
        <button
          type="button"
          class="icon-button"
          aria-label="关闭清理确认"
          :disabled="busy"
          @click="emit('close')"
        >
          <Icon name="close" />
        </button>
      </div>
      <div class="removal-body">
        <p>
          <strong>{{ sourceName }}</strong><template v-if="!batch"> · {{ captures[0]?.filename }}</template>
        </p>
        <ul v-if="batch" class="batch-confirm-list" aria-label="待处理批次">
          <li v-for="capture in captures" :key="capture.capture_id">{{ capture.filename }} <code>{{ capture.capture_id }}</code></li>
        </ul>
        <code v-else>{{ captures[0]?.capture_id }}</code>
        <p v-if="mode === 'raw'">
          将删除原始抓包文件及逐包索引。保留批次摘要、双向流、秒级曲线、协议分布和告警；协议树与
          Hex 将不可查询。
        </p>
        <p v-else>
          将永久删除所列批次的原包、逐包索引、会话、统计与
          {{ captures.reduce((count, capture) => count + capture.alert_count, 0) }} 条告警。采集任务历史保留，并标记结果已删除。
        </p>
        <p class="muted">
          正在导入、解析、采集或被查询的批次会拒绝清理。清理失败会保留恢复记录，重试不会重复删除其他批次。
        </p>
        <div v-if="error" role="alert" class="notice error">{{ error }}</div>
      </div>
      <div class="dialog-actions">
        <button
          type="button"
          class="button"
          :disabled="busy"
          @click="emit('close')"
        >
          取消</button
        ><button class="button danger" :disabled="busy" type="submit">
          {{
            busy
              ? "正在处理…"
              : mode === "raw"
                ? "确认清理原包"
                : "确认删除批次"
          }}
        </button>
      </div>
    </form>
  </dialog>
</template>
