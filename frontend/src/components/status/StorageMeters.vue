<script setup lang="ts">
import { Database, HardDrive } from "@lucide/vue";
import { computed } from "vue";
import type { NodeSnapshot } from "@/composables/useNodeStatus";
import { bytes } from "@/utils/format";

const props = defineProps<{ snapshot?: NodeSnapshot }>();
const storage = computed(() => props.snapshot?.storage);
const quota = computed(() => storage.value?.policy.raw_quota_bytes ?? 0);
const used = computed(() => storage.value?.usage.accounted_bytes ?? 0);
const disk = computed(() => storage.value ? (1 - storage.value.disk.free_ratio) * 100 : 0);
</script>

<template>
  <div class="storage-meters">
    <p v-if="snapshot?.storageError" class="status-muted" :title="snapshot.storageError">存储状态暂不可用</p>
    <template v-else>
      <div>
        <p><Database :size="14" />原包与预留
          <strong>{{ storage ? bytes(used) + " / " + bytes(quota) : "—" }}</strong>
        </p>
        <div class="meter-track">
          <i :style="{ width: quota ? Math.min(100, used * 100 / quota) + '%' : '0%' }" />
        </div>
      </div>
      <div>
        <p><HardDrive :size="14" />磁盘占用
          <strong>{{ storage ? disk.toFixed(1) + "%" : "—" }}</strong>
        </p>
        <div class="meter-track disk" :class="{ unsafe: storage && (!storage.disk.safe || storage.disk.resume_safe === false) }">
          <i :style="{ width: disk + '%' }" />
        </div>
      </div>
    </template>
  </div>
</template>
