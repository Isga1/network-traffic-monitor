<script setup lang="ts">
import { getActivePinia, storeToRefs } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
const pinia = getActivePinia()!;
const store = useWorkspaceStore();
const {
  view, nodes, sourceNodeId, monitorNodeId, captureNodes, pageTitle, pageDescription,
  removalTarget, health, connectionError, error, analysisKind, autoRefresh, currentJob,
  pending, addressEditor, sourceName,
} = storeToRefs(store);
const {
  chooseMonitorNode, switchSource, afterRemoval, addressSaved, refreshScope, openUpload,
  refresh, pollJobs, initialize, dispose, number, states,
} = store;

import { onMounted, onUnmounted } from "vue";
import { RouterView } from "vue-router";
import { usePolling } from "@/composables/usePolling";
import AppSidebar from "@/components/layout/AppSidebar.vue";
import AppTopbar from "@/components/layout/AppTopbar.vue";
import UploadDialog from "@/components/capture/UploadDialog.vue";
import CaptureRemoval from "@/components/capture/CaptureRemoval.vue";
import AddressBookEditor from "@/components/analysis/AddressBookEditor.vue";
import Icon from "@/components/common/AppIcon.vue";
import Button from "@/components/ui/button/Button.vue";
import ErrorState from "@/components/states/ErrorState.vue";
defineProps<{ authenticated?: boolean }>();
const emit = defineEmits<{ logout: [] }>();

const jobPoller = usePolling(() => pollJobs(), 1500);
const scopePoller = usePolling(() => {
  if (view.value === "analysis" && analysisKind.value === "monitor" && autoRefresh.value)
    return refreshScope("automatic");
}, 2000);

onMounted(async () => {
  jobPoller.start();
  scopePoller.start();
  await initialize();
});
onUnmounted(() => {
  jobPoller.stop();
  scopePoller.stop();
  dispose();
  store.$dispose();
  delete pinia.state.value[store.$id];
});
</script>

<template>
  <div class="app-shell">
    <AppSidebar />
    <div class="main-shell">
      <AppTopbar :authenticated="authenticated" @logout="emit('logout')" />
      <main>
        <div class="page-heading">
          <div>
            <div class="eyebrow">{{ $route.meta.eyebrow }}</div>
            <h1>
              {{ pageTitle }}
            </h1>
            <p>
              {{ pageDescription }}
            </p>
          </div>
          <Button
            v-if="['analysis', 'history', 'tasks'].includes(view)"
            variant="primary"
            class="button primary"
            :disabled="!health?.analysis_ready"
            @click="openUpload"
          >
            <Icon name="upload" :size="18" />{{
              sourceNodeId ? "导入本地文件" : "导入抓包文件"
            }}
          </Button>
        </div>
        <ErrorState
          v-if="error || connectionError"
          :message="error || connectionError"
          dismissible
          @retry="refresh"
          @close="
            error = '';
            connectionError = '';
          "
        />
        <div
          v-if="health && !health.analysis_ready"
          class="notice warning"
          role="alert"
        >
          <Icon name="info" :size="18" /><span
            >{{ health.tshark.message }}。本地导入不可用，历史结果和远程节点仍可访问。请在节点管理中检查运行环境。</span
          >
        </div>
        <div
          v-if="currentJob"
          class="notice job-notice"
          :class="{ error: currentJob.status === 'failed' }"
          role="status"
        >
          <span v-if="pending" class="spinner" /><Icon
            v-else
            :name="currentJob.status === 'completed' ? 'check' : 'info'"
            :size="18"
          /><span
            ><strong>{{ states[currentJob.status] }}</strong> ·
            {{ currentJob.filename
            }}<template v-if="currentJob.status === 'analyzing'">
              · 已读取 {{ number(currentJob.processed_packets) }} 个包</template
            ><template v-if="currentJob.error">
              · {{ currentJob.error.message }}</template
            ></span
          ><button
            v-if="!pending"
            class="icon-button"
            aria-label="关闭任务提示"
            @click="currentJob = null"
          >
            <Icon name="close" :size="16" />
          </button>
        </div>

        <div
          v-if="
            ['analysis', 'history', 'rules', 'monitor', 'storage'].includes(
              view,
            )
          "
          v-show="view !== 'monitor' || captureNodes.length > 0"
          class="source-switch"
        >
          <label
            ><Icon name="network" :size="16" />数据来源<select
              :value="view === 'monitor' ? monitorNodeId : sourceNodeId"
              aria-label="数据来源"
              @change="view === 'monitor'
                ? chooseMonitorNode(($event.target as HTMLSelectElement).value)
                : switchSource(($event.target as HTMLSelectElement).value)"
            >
              <option v-if="view !== 'monitor'" value="">本地面板</option>
              <option
                v-for="node in (view === 'monitor' ? captureNodes : nodes)"
                :key="node.node_id"
                :value="node.node_id"
              >
                {{ node.name
                }}{{ node.reachability === "online" ? "" : " · 暂不可达" }}
              </option>
            </select></label
          ><span>{{
            (view === 'monitor' ? monitorNodeId : sourceNodeId)
              ? "采集与原始数据保存在该节点"
              : "手动上传文件的本地分析结果"
          }}</span>
        </div>
        <RouterView v-slot="{ Component }">
          <component :is="Component" />
        </RouterView>
        <footer class="page-footer">
          <span><Icon name="pulse" :size="15" />流量观测台</span
          ><span>离线解析 · 历史留存 · 按需回溯</span>
        </footer>
      </main>
    </div>
    <UploadDialog />
    <CaptureRemoval
      v-if="removalTarget"
      :captures="removalTarget.captures"
      :batch="removalTarget.batch"
      :api-prefix="removalTarget.nodeId ? `/nodes/${removalTarget.nodeId}` : ''"
      :source-name="removalTarget.source"
      :mode="removalTarget.mode"
      @close="removalTarget = null"
      @removed="afterRemoval"
    />
    <AddressBookEditor v-if="addressEditor !== null" :address="addressEditor"
      :node-id="sourceNodeId" :node-name="sourceName" @close="addressEditor = null" @saved="addressSaved" />
  </div>
</template>
