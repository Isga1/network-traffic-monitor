<script setup lang="ts">
import { defineAsyncComponent, watch } from "vue";
import { panelId } from "@/composables/useNodeStatus";
import { useWorkspaceSession } from "@/composables/useWorkspaceSession";
import type { HistoryCapture, NodeInfo } from "@/types";
import ErrorState from "@/components/states/ErrorState.vue";
import AddressBookEditor from "@/components/analysis/AddressBookEditor.vue";

const AnalysisView = defineAsyncComponent(() => import("@/views/AnalysisView.vue"));
const MonitorView = defineAsyncComponent(() => import("@/views/MonitorView.vue"));
const HistoryView = defineAsyncComponent(() => import("@/views/HistoryView.vue"));

const props = defineProps<{
  node: NodeInfo;
  nodes: NodeInfo[];
  tab: "analysis" | "monitor" | "history";
  initialCapture?: HistoryCapture;
}>();
const store = useWorkspaceSession();
// The parent resolves the URL against the registry and keys this component by node.
const source = props.node.node_id === panelId ? "" : props.node.node_id;
store.sourceNodeId = source;
store.monitorNodeId = source;
store.loading = false;
watch(() => props.nodes, nodes => {
  store.health = nodes.find(item => item.node_id === panelId)?.health ?? null;
  store.nodes = nodes.filter(item => item.node_id !== panelId);
}, { immediate: true });

async function loadTab(initial?: HistoryCapture) {
  if (props.tab === "history") await store.run(() => store.loadHistory());
  else if (props.tab === "analysis") {
    if (initial) await store.selectCapture(initial.capture_id, source, initial.analysis_kind);
    else await store.switchSource(source);
  }
}

watch(() => props.tab, (tab, previous) => {
  // History and monitor actions that open a specific result already start its request.
  if (previous && tab === "analysis" && store.view === tab) return;
  store.view = tab;
  store.error = "";
  void loadTab(previous ? undefined : props.initialCapture);
}, { immediate: true });
</script>

<template>
  <div class="node-workspace">
    <ErrorState v-if="store.error" :message="store.error" dismissible
      @retry="loadTab()" @close="store.error = ''" />
    <MonitorView v-if="tab === 'monitor'" />
    <HistoryView v-else-if="tab === 'history'" readonly />
    <AnalysisView v-else />
    <AddressBookEditor v-if="store.addressEditor !== null" :address="store.addressEditor"
      :node-id="source" :node-name="store.sourceName"
      @close="store.addressEditor = null" @saved="store.addressSaved" />
  </div>
</template>

<style scoped>
.node-workspace { min-width: 0; }
</style>
