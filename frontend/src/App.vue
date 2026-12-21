<script setup lang="ts">
import { onMounted, onUnmounted } from "vue";
import { RouterView, useRoute } from "vue-router";
import { storeToRefs } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
import { useThemeStore } from "@/stores/theme";
import { usePolling } from "@/composables/usePolling";
import GlassBackground from "@/components/layout/GlassBackground.vue";
import GlassHeader from "@/components/layout/GlassHeader.vue";
import Icon from "@/components/common/AppIcon.vue";
import UploadDialog from "@/components/capture/UploadDialog.vue";
import CaptureRemoval from "@/components/capture/CaptureRemoval.vue";
import AddressBookEditor from "@/components/analysis/AddressBookEditor.vue";

defineProps<{ authenticated?: boolean }>();
const emit = defineEmits<{ logout: [] }>();

useThemeStore();
const route = useRoute();
const store = useWorkspaceStore();
const {
  sourceNodeId,
  sourceName,
  removalTarget,
  addressEditor,
  analysisKind,
  autoRefresh,
} = storeToRefs(store);

const jobPoller = usePolling(() => store.pollJobs(), 1500);
const scopePoller = usePolling(() => {
  const isAnalysisRoute =
    route.name === "node-detail" && route.query.tab === "analysis";
  if (isAnalysisRoute && analysisKind.value === "monitor" && autoRefresh.value) {
    return store.refreshScope("automatic");
  }
}, 2000);

onMounted(async () => {
  jobPoller.start();
  scopePoller.start();
  await store.initialize();
});

onUnmounted(() => {
  jobPoller.stop();
  scopePoller.stop();
  store.dispose();
});
</script>

<template>
  <div class="glass-app-shell">
    <GlassBackground />
    <GlassHeader :authenticated="authenticated" @logout="emit('logout')" />

    <main class="glass-main-area">
      <RouterView />
    </main>

    <footer class="glass-footer">
      <span><Icon name="pulse" :size="14" />流量观测台 · Glassmorphism</span>
      <span>节点卡片总览 · 深度流量分析 · 后台策略配置</span>
    </footer>

    <UploadDialog />
    <CaptureRemoval
      v-if="removalTarget"
      :captures="removalTarget.captures"
      :batch="removalTarget.batch"
      :api-prefix="removalTarget.nodeId ? `/nodes/${removalTarget.nodeId}` : ''"
      :source-name="removalTarget.source"
      :mode="removalTarget.mode"
      @close="removalTarget = null"
      @removed="store.afterRemoval"
    />
    <AddressBookEditor
      v-if="addressEditor !== null"
      :address="addressEditor"
      :node-id="sourceNodeId"
      :node-name="sourceName"
      @close="addressEditor = null"
      @saved="store.addressSaved"
    />
  </div>
</template>

<style scoped>
.glass-app-shell {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
}

.glass-main-area {
  flex: 1 0 auto;
  width: 100%;
  padding: 0;
  margin: 0;
}

.glass-footer {
  max-width: 1320px;
  width: 100%;
  margin: 0 auto;
  padding: 18px 20px 26px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 11.5px;
  opacity: 0.65;
}

.glass-footer span {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
</style>
