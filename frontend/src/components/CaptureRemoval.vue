<script setup lang="ts">
import { nextTick, onMounted, ref } from "vue";
import Icon from "./AppIcon.vue";
import { request, type Capture } from "../api";
const props = defineProps<{
  capture: Capture;
  apiPrefix: string;
  sourceName: string;
  mode: "raw" | "batch";
}>();
const emit = defineEmits<{ close: []; removed: [mode: "raw" | "batch"] }>();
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
    const result = await request<{ mode: "raw" | "batch" }>(
      `${props.apiPrefix}/captures/${props.capture.capture_id}${props.mode === "raw" ? "/raw" : ""}`,
      { method: "DELETE" },
    );
    emit("removed", result.mode);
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
          {{ mode === "raw" ? "确认清理原包" : "确认删除整个批次" }}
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
          <strong>{{ sourceName }}</strong> · {{ capture.filename }}
        </p>
        <code>{{ capture.capture_id }}</code>
        <p v-if="mode === 'raw'">
          将删除原始抓包文件及逐包索引。保留批次摘要、双向流、秒级曲线、协议分布和告警；协议树与
          Hex 将不可查询。
        </p>
        <p v-else>
          将永久删除本批次的原包、逐包索引、会话、统计与
          {{ capture.alert_count }} 条告警。采集任务历史保留，并标记结果已删除。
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
