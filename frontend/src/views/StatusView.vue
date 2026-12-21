<script setup lang="ts">
import { computed, defineAsyncComponent } from "vue";
import { useRoute } from "vue-router";
import { Activity, LogOut, RefreshCw, Settings2, TriangleAlert } from "@lucide/vue";
import ThemeButton from "@/components/layout/ThemeButton.vue";
import NodeCard from "@/components/status/NodeCard.vue";
import { panelId, useNodeStatus } from "@/composables/useNodeStatus";
import "@/assets/status.css";

const NodeDetail = defineAsyncComponent(() => import("@/components/status/NodeDetail.vue"));
defineProps<{ authenticated?: boolean }>();
const emit = defineEmits<{ logout: [] }>();
const route = useRoute();
const nodeId = computed(() => String(route.params.nodeId ?? ""));
const { nodes, selected, snapshots, busy, error, refresh } = useNodeStatus(nodeId);
const query = computed(() => selected.value && nodeId.value !== panelId ? { node: nodeId.value } : {});
</script>

<template>
  <div class="status-page">
    <header class="status-header">
      <RouterLink to="/" class="brand" aria-label="流量观测台首页">
        <span class="brand-mark"><Activity :size="25" /></span>流量观测台
      </RouterLink>
      <nav aria-label="面板操作">
        <button class="glass-action" title="刷新节点状态" aria-label="刷新节点状态"
          :disabled="busy" @click="refresh(true)">
          <RefreshCw :size="18" :class="{ 'status-spinning': busy }" />
        </button>
        <ThemeButton />
        <RouterLink :to="{ name: 'nodes', query }" class="glass-action admin-entry" aria-label="管理后台">
          <Settings2 :size="18" /><span>管理后台</span>
        </RouterLink>
        <button v-if="authenticated" class="glass-action" title="退出登录" aria-label="退出登录" @click="emit('logout')">
          <LogOut :size="18" />
        </button>
      </nav>
    </header>
    <main class="status-main">
      <div v-if="error" class="status-notice glass-pane" role="alert">
        <TriangleAlert :size="18" />{{ error }}
        <button :disabled="busy" @click="refresh(true)">重试</button>
      </div>
      <template v-if="!nodeId">
        <h1 class="visually-hidden">节点状态</h1>
        <div v-if="nodes.length" class="status-grid">
          <NodeCard v-for="node in nodes" :key="node.node_id" :node="node" :snapshot="snapshots.get(node.node_id)" />
        </div>
      </template>
      <NodeDetail v-else-if="selected" :key="nodeId" :node="selected"
        :snapshot="snapshots.get(nodeId)" :query="query" />
      <section v-else-if="!busy && !error" class="status-notice glass-pane">
        <h1>节点不存在或已移除</h1>
        <RouterLink to="/">返回节点首页</RouterLink>
      </section>
      <div v-if="!nodes.length && busy" class="status-notice glass-pane" role="status">
        <RefreshCw class="status-spinning" :size="18" />正在读取节点状态…
      </div>
    </main>
  </div>
</template>
