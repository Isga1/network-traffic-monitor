<script setup lang="ts">
import { computed } from "vue";
import { Monitor, Server } from "@lucide/vue";
import { nodeStates, type NodeInfo } from "@/api";
import { panelId } from "@/composables/useNodeStatus";

const props = defineProps<{ node: NodeInfo; detail?: boolean }>();
const version = __MONITOR_VERSION__;
const local = computed(() => props.node.node_id === panelId);
</script>

<template>
  <div class="node-heading">
    <span class="device-icon" :class="{ local }">
      <Monitor v-if="local" :size="24" /><Server v-else :size="23" />
    </span>
    <div class="node-identity">
      <component :is="detail ? 'h1' : 'h2'" :title="node.name">{{ node.name }}</component>
      <p v-if="node.health && !node.health.analysis_ready">分析引擎未就绪</p>
      <p v-else-if="!local && node.health && !node.health.capture_ready">采集服务未就绪</p>
      <p v-else-if="local">本地面板 · v{{ version }}</p>
      <p v-else>
        {{ node.transport === "wss" ? "WSS" : node.base_url?.startsWith("https:") ? "HTTPS" : "HTTP" }}
        · Agent {{ node.agent_version || "" }}
      </p>
    </div>
    <span class="reachability" :data-state="node.reachability">
      <i />{{ nodeStates[node.reachability] || "未知" }}
    </span>
  </div>
</template>
