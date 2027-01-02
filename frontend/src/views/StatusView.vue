<script setup lang="ts">
import { computed, defineAsyncComponent } from "vue";
import { useRoute } from "vue-router";
import { RefreshCw, TriangleAlert } from "@lucide/vue";
import GlassHeader from "@/components/layout/GlassHeader.vue";
import HomeView from "./HomeView.vue";
import { panelId, useNodeStatus } from "@/composables/useNodeStatus";
import { detailTab } from "@/router/names";
import "@/assets/status.css";

const NodeDetail = defineAsyncComponent(() => import("@/components/status/NodeDetail.vue"));
defineProps<{ authenticated?: boolean }>();
const emit = defineEmits<{ logout: [] }>();
const route = useRoute();
const nodeId = computed(() => String(route.params.nodeId ?? ""));
const tab = computed(() => detailTab(route.query.tab));
const { nodes, selected, registryLoaded, snapshots, busy, error, refresh } = useNodeStatus(
  nodeId, computed(() => !nodeId.value || tab.value === "overview"),
);
const health = computed(() => nodes.value.find(node => node.node_id === panelId)?.health);
</script>

<template>
  <GlassHeader :refreshing="busy" :authenticated="authenticated"
    @refresh="refresh(true)" @logout="emit('logout')" />
  <main class="glass-main">
    <div v-if="health?.analysis_ready === false" class="status-notice notice warning" role="alert">
      <TriangleAlert :size="18" />{{ health.tshark?.message || "解析引擎未就绪" }}。本地导入不可用。
      <RouterLink :to="{ name: 'nodes' }">检查运行环境</RouterLink>
    </div>
    <div v-if="error" class="status-notice glass-pane" role="alert">
      <TriangleAlert :size="18" />{{ error }}
      <button :disabled="busy" @click="refresh(true)">重试</button>
    </div>
    <div v-if="!nodes.length && busy" class="status-notice glass-pane" role="status">
      <RefreshCw class="status-spinning" :size="18" />正在读取节点状态…
    </div>
    <HomeView v-else-if="!nodeId && (nodes.length || registryLoaded)" :registry-loaded="registryLoaded" :nodes="nodes" :snapshots="snapshots" />
    <NodeDetail v-else-if="selected" :key="nodeId" :node="selected" :nodes="nodes"
      :snapshot="snapshots.get(nodeId)" :tab="tab" />
    <section v-else-if="!busy && !error" class="status-notice glass-pane">
      <h1>节点不存在或已移除</h1>
      <RouterLink to="/">返回节点首页</RouterLink>
    </section>
  </main>
</template>
