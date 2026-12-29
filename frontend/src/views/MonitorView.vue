<script setup lang="ts">
import { storeToRefs } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
import MonitorView from "@/components/monitor/MonitorView.vue";

const store = useWorkspaceStore();
const { view, monitorNodeId, monitorPrefix } = storeToRefs(store);
const { openRemoteCapture, openMonitor } = store;
</script>

<template>
        <MonitorView
          :key="monitorPrefix"
          :api-prefix="monitorPrefix"
          @deploy="view = 'nodes'"
          @open-capture="openRemoteCapture($event, monitorNodeId)"
          @open-monitor="openMonitor"
        />

</template>
