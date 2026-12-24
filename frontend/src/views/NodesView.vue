<script setup lang="ts">
import { useRoute } from "vue-router";
import { useWorkspaceStore } from "@/stores/workspace";
import AgentInstaller from "@/components/nodes/AgentInstaller.vue";
import NodeManager from "@/components/nodes/NodeManager.vue";
import RuntimeStatus from "@/components/nodes/RuntimeStatus.vue";

const store = useWorkspaceStore();
const initialNode = useRoute().query.node;
</script>

<template>
  <NodeManager
    :initial-node="typeof initialNode === 'string' ? initialNode : store.sourceNodeId"
    @nodes-changed="store.updateNodes"
    @open-capture="store.openRemoteCapture"
  />
  <AgentInstaller :nodes="store.nodes" @changed="store.loadNodes(false)" />
  <RuntimeStatus />
</template>
