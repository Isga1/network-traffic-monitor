<script setup lang="ts">
import { computed } from "vue";
import { diskPercent, diskWarning, type NodeSnapshot } from "@/composables/useNodeStatus";
import { bytes } from "@/utils/format";

const props = defineProps<{ snapshot?: NodeSnapshot }>();
const storage = computed(() => props.snapshot?.storage);
const quota = computed(() => storage.value?.policy?.raw_quota_bytes);
const used = computed(() => storage.value?.usage?.accounted_bytes);
const percent = computed(() => diskPercent(storage.value?.disk));
const warning = computed(() => diskWarning(storage.value?.disk));
</script>

<template>
  <div class="storage-meters">
    <p v-if="snapshot?.storageError" class="danger-text" role="alert">存储状态暂不可用 · {{ snapshot.storageError }}</p>
    <p v-else-if="!storage" role="status">正在读取存储用量…</p>
    <template v-else>
      <div>
        <p>原包与预留 <strong>{{ bytes(used) }} / {{ bytes(quota) }}</strong></p>
        <div v-if="quota && used != null" class="meter-track" aria-hidden="true">
          <i :style="{ width: Math.min(100, used * 100 / quota) + '%' }" />
        </div>
      </div>
      <div>
        <p>磁盘占用 <span v-if="warning" class="danger-text" role="alert">{{ warning }}</span>
          <strong>{{ percent ?? "—" }}</strong>
        </p>
        <div v-if="percent" class="meter-track disk" :class="{ unsafe: warning }" aria-hidden="true">
          <i :style="{ width: percent }" />
        </div>
      </div>
      <p>原包 {{ bytes(storage.usage?.used_bytes) }} · 数据库 {{ bytes(storage.usage?.database_bytes) }} · 磁盘剩余 {{ bytes(storage.disk?.free_bytes) }}</p>
    </template>
  </div>
</template>
