<script setup lang="ts">
import { storeToRefs } from "pinia";
import { onMounted, ref } from "vue";
import { RouterView, useRoute } from "vue-router";
import { nodePrefix } from "@/api/nodes";
import { usePolling } from "@/composables/usePolling";
import { useWorkspaceSession } from "@/composables/useWorkspaceSession";
import { number } from "@/utils/format";
import { states } from "@/utils/labels";
import AdminLayout from "@/components/layout/AdminLayout.vue";
import GlassHeader from "@/components/layout/GlassHeader.vue";
import UploadDialog from "@/components/capture/UploadDialog.vue";
import CaptureRemoval from "@/components/capture/CaptureRemoval.vue";
import AddressBookEditor from "@/components/analysis/AddressBookEditor.vue";
import Icon from "@/components/common/AppIcon.vue";
import Button from "@/components/ui/button/Button.vue";
import ErrorState from "@/components/states/ErrorState.vue";
defineProps<{ authenticated?: boolean }>();
const emit = defineEmits<{ logout: [] }>();

const store = useWorkspaceSession();
const route = useRoute();
const {
  view, nodes, sourceNodeId, monitorNodeId, captureNodes, pageTitle, pageDescription,
  removalTarget, health, connectionError, error, currentJob, pending, addressEditor, sourceName,
} = storeToRefs(store);
const {
  chooseMonitorNode, switchSource, afterRemoval, addressSaved, openUpload,
  refresh, pollJobs, initialize,
} = store;

const refreshing = ref(false);
async function refreshAll() {
  refreshing.value = true;
  try {
    await Promise.allSettled([store.loadNodes(true), refresh()]);
  } finally {
    refreshing.value = false;
  }
}

const jobPoller = usePolling(() => pollJobs(), 1500);
const resolvingSource = ref(!!route.query.node);
onMounted(async () => {
  jobPoller.start();
  await initialize();
  resolvingSource.value = false;
});
</script>

<template>
  <GlassHeader admin :health="health" :refreshing="refreshing" :authenticated="authenticated"
    @refresh="refreshAll" @logout="emit('logout')" />
  <main class="glass-main">
    <AdminLayout>
      <div class="admin-heading">
        <div>
          <div class="eyebrow">{{ $route.meta.eyebrow }}</div>
          <h1>{{ pageTitle }}</h1>
          <p>{{ pageDescription }}</p>
        </div>
        <div class="admin-actions">
          <button type="button" class="button small" :class="{ active: view === 'analysis' }"
            @click="store.openAnalysis()">
            <Icon name="chart" :size="16" />流量分析
          </button>
          <button type="button" class="button small" :class="{ active: view === 'monitor' }"
            @click="store.openContinuous()">
            <Icon name="pulse" :size="16" />持续监控
          </button>
          <Button v-if="['analysis', 'history', 'tasks'].includes(view)" variant="primary"
            class="button primary" :disabled="!health?.analysis_ready" @click="openUpload">
            <Icon name="upload" :size="18" />{{ sourceNodeId ? "导入本地文件" : "导入抓包文件" }}
          </Button>
        </div>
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
          !resolvingSource && ['analysis', 'history', 'rules', 'monitor', 'storage'].includes(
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
      <RouterView v-if="!resolvingSource" />
    </AdminLayout>
  </main>
  <UploadDialog />
  <CaptureRemoval
    v-if="removalTarget"
    :captures="removalTarget.captures"
    :batch="removalTarget.batch"
    :api-prefix="nodePrefix(removalTarget.nodeId)"
    :source-name="removalTarget.source"
    :mode="removalTarget.mode"
    @close="removalTarget = null"
    @removed="afterRemoval"
  />
  <AddressBookEditor v-if="addressEditor !== null" :address="addressEditor"
    :node-id="sourceNodeId" :node-name="sourceName" @close="addressEditor = null" @saved="addressSaved" />
</template>

<style scoped>
.admin-heading, .admin-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}
.admin-heading {
  justify-content: space-between;
  margin: 4px 0 20px;
}
.admin-heading h1 { font-size: 25px; font-weight: 700; }
.admin-heading p { margin-top: 5px; font-size: 13px; color: var(--secondary); }
.admin-actions .active { background: var(--selected); color: var(--green); }
@media (max-width: 640px) {
  .admin-actions { gap: 6px; }
  .admin-actions .button { padding: 0 8px; font-size: 12px; min-height: 36px; }
  .admin-heading h1 { font-size: 21px; }
}
</style>
