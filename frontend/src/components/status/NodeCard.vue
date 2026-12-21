<script setup lang="ts">
import { computed } from "vue";
import { Activity, ArrowUpRight, Box, Clock3, CloudOff, Server } from "@lucide/vue";
import { bytes, date, number, type NodeInfo } from "@/api";
import type { NodeSnapshot } from "@/composables/useNodeStatus";
import NodeHeading from "./NodeHeading.vue";
import StorageMeters from "./StorageMeters.vue";

const props = defineProps<{ node: NodeInfo; snapshot?: NodeSnapshot }>();
const latest = computed(() => props.snapshot?.history?.items[0]);
const checked = computed(() => {
  const time = props.node.checked_at;
  if (!time) return "尚未检查";
  const today = new Date(time).toDateString() === new Date().toDateString();
  return "上次检查 " + date(time, today);
});
</script>

<template>
  <RouterLink class="status-card glass-pane" :to="{ name: 'detail', params: { nodeId: node.node_id } }"
    :aria-label="`查看${node.name}详情`">
    <NodeHeading :node="node" />
    <div v-if="node.reachability === 'online'" class="card-body">
      <div v-if="latest || !snapshot" class="card-traffic">
        <div>
          <p><Activity :size="15" />{{ latest?.analysis_kind === 'monitor' ? '监控累计流量' : '最近批次流量' }}</p>
          <strong>{{ latest ? bytes(latest.total_byte_count) : "—" }}</strong>
        </div>
        <div>
          <p><Box :size="15" />数据包</p>
          <strong>{{ latest ? number(latest.total_packet_count) : "—" }}</strong>
        </div>
      </div>
      <div v-else class="card-empty status-muted" :title="snapshot.historyError">
        <Activity :size="19" />{{ snapshot.historyError ? "批次数据暂不可用" : "暂无采集或导入记录" }}
      </div>
      <StorageMeters :snapshot="snapshot" />
    </div>
    <div v-else class="card-body card-offline">
      <div aria-hidden="true"><Server :size="24" /><i /><CloudOff :size="25" /></div>
      <p>{{ node.error || (node.reachability === "unknown" ? "等待节点首次连接" : "暂时无法获取节点数据") }}</p>
    </div>
    <div class="card-link">
      <span :title="date(node.checked_at)"><Clock3 :size="14" />{{ checked }}</span>
      <span>查看详情<ArrowUpRight :size="16" /></span>
    </div>
  </RouterLink>
</template>
