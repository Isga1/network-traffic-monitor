<script setup lang="ts">
import type { CaptureInterface } from "@/types";
import type { LocalIpMode } from "@/types/addresses";
import { localIpReason } from "@/utils/analysis/local-addresses";

defineProps<{ selectedInterface?: CaptureInterface; disabled?: boolean }>();
const mode = defineModel<LocalIpMode>("mode", { required: true });
const manual = defineModel<string>({ required: true });
</script>

<template>
  <div class="local-ip-picker">
    <label>本机 IP 模式
      <select v-model="mode" aria-label="本机 IP 模式" :disabled="disabled">
        <option value="auto">自动识别</option>
        <option value="manual">手动指定</option>
      </select>
    </label>
    <label v-if="mode === 'manual'">本机 IP
      <input v-model="manual" aria-label="本机 IP" :disabled="disabled"
        placeholder="多个地址用逗号分隔，留空使用自动识别" />
    </label>
    <span v-else-if="selectedInterface" class="muted" aria-live="polite">
      {{ selectedInterface.addresses.join("、") || localIpReason(selectedInterface.address_reason || "no_interface_addresses") }}
    </span>
  </div>
</template>

<style scoped>
.local-ip-picker {
  display: grid;
  gap: 0.35rem;
  min-width: 0;
}
.muted {
  overflow-wrap: anywhere;
}
</style>
