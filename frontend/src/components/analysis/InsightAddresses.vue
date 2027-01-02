<script setup lang="ts">
import InfoHint from "@/components/common/InfoHint.vue";
import { onUnmounted, ref } from "vue";
import { fetchCaptureOptions } from "@/api/captures";
import { querySignal } from "@/api/client";
import { localIpReason } from "@/utils/analysis/local-addresses";
import { number } from "@/utils/format";
import Icon from "../common/AppIcon.vue";

const props = defineProps<{
  apiPrefix: string;
  interfaceName?: string | null;
  active?: string[];
  assigned: number;
  unassigned: number;
  indexReady: boolean;
  busy: boolean;
  error: string;
}>();
const emit = defineEmits<{ recalculate: [addresses: string] }>();
const input = ref(props.active?.join(", ") || "");
const reading = ref(false);
const message = ref("");
const controller = new AbortController();
onUnmounted(() => controller.abort());

async function fillAddresses() {
  reading.value = true;
  message.value = "";
  try {
    const options = await fetchCaptureOptions(props.apiPrefix, {
      signal: querySignal(controller.signal),
    });
    const item = options.items.find((entry) => entry.name === props.interfaceName);
    if (!item) message.value = localIpReason("interface_unavailable");
    else if (!item.addresses.length)
      message.value = localIpReason(item.address_reason || "no_interface_addresses");
    else input.value = item.addresses.join(", ");
  } catch (reason) {
    message.value = reason instanceof Error ? reason.message : "无法读取网卡地址";
  } finally {
    reading.value = false;
  }
}
function submit() {
  message.value = "";
  const addresses = input.value.split(/[,，\s]+/).filter(Boolean);
  if (!addresses.length) {
    message.value = "请填写采集时的本机 IP";
    return;
  }
  emit("recalculate", addresses.join(","));
}
</script>

<template>
  <form class="panel insight-addresses" @submit.prevent="submit">
    <strong>
      <Icon name="network" :size="16" />
      {{ active?.length ? "临时重算结果" : "按本机 IP 重算远端排行" }}
      <InfoHint v-if="active !== undefined && indexReady" label="临时统计说明">请使用采集时的地址。仅重算当前范围内有逐包索引的报文，保留原始历史记录。</InfoHint>
      <span>已识别远端 {{ number(assigned) }} 包 · 未归属 {{ number(unassigned) }} 包</span>
    </strong>
    <p v-if="active === undefined">当前节点版本不支持临时重算，请更新 Agent 后再试。</p>
    <p v-else-if="!indexReady">逐包索引已不可用，仅凭协议汇总无法还原远端。请查看仍保留索引的批次或时间范围。</p>
    <template v-else>
      <div class="address-actions">
        <input v-model="input" aria-label="临时本机 IP" placeholder="本机 IPv4 或 IPv6，多个地址用逗号分隔"
          :disabled="reading || busy" @input="message = ''" />
        <button v-if="apiPrefix && interfaceName" type="button" class="button small"
          :disabled="reading || busy" @click="fillAddresses">
          {{ reading ? "正在读取…" : "填入当前网卡 IP" }}
        </button>
        <button type="submit" class="button primary small" :disabled="reading || busy">临时重算</button>
        <button v-if="active.length" type="button" class="text-button" :disabled="reading || busy"
          @click="emit('recalculate', '')">恢复原统计</button>
      </div>
      <p v-if="message || error" class="address-error" role="alert">{{ message || error }}</p>
    </template>
  </form>
</template>

<style scoped>
.insight-addresses {
  grid-column: 1 / -1;
  padding: 16px 20px;
  font-size: 13px;
  min-width: 0;
}
strong, .address-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 9px;
}
strong { color: var(--green); }
strong span { color: var(--secondary); font-weight: 400; }
p { margin: 6px 0 0; color: var(--secondary); line-height: 1.6; }
.address-actions { margin-top: 12px; }
input { min-width: 0; flex: 1 1 320px; }
.address-error { color: var(--danger); }
</style>
