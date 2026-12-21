<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { storeToRefs } from "pinia";
import Icon from "@/components/common/AppIcon.vue";
import AnalysisView from "@/views/AnalysisView.vue";
import HistoryView from "@/views/HistoryView.vue";
import MonitorView from "@/components/monitor/MonitorView.vue";
import { useThemeStore } from "@/stores/theme";
import { useWorkspaceStore } from "@/stores/workspace";
import { bytes, date, number, request, type HistoryCapture, type Page } from "@/api/index";

const route = useRoute();
const router = useRouter();
const theme = useThemeStore();
const workspace = useWorkspaceStore();
const { nodes, health, history, error, connectionError, loading } = storeToRefs(workspace);

type DetailTab = "overview" | "monitor" | "analysis" | "history";

const nodeId = computed(() => String(route.params.id || "local"));
const isLocal = computed(() => nodeId.value === "local");
const activeTab = ref<DetailTab>("overview");

const currentNode = computed(() =>
  isLocal.value ? null : nodes.value.find((n) => n.node_id === nodeId.value) || null,
);

const allSelectableNodes = computed(() => {
  const list = [{ id: "local", name: "本地观测节点" }];
  for (const n of nodes.value) {
    list.push({ id: n.node_id, name: n.name });
  }
  return list;
});

const currentIndex = computed(() =>
  allSelectableNodes.value.findIndex((n) => n.id === nodeId.value),
);

const nodeTitle = computed(() =>
  isLocal.value ? "本地观测节点" : currentNode.value?.name || "未知节点",
);

const isOnline = computed(() =>
  isLocal.value
    ? Boolean(health.value?.analysis_ready ?? true)
    : currentNode.value?.reachability === "online",
);

const reachabilityLabels: Record<string, string> = {
  online: "在线",
  offline: "离线",
  timeout: "连接超时",
  unauthorized: "令牌无效",
  invalid: "服务不兼容",
  unknown: "待检查",
};

const statusLabel = computed(() =>
  isLocal.value
    ? health.value?.analysis_ready
      ? "在线"
      : "降级"
    : reachabilityLabels[currentNode.value?.reachability || "unknown"] ||
      currentNode.value?.reachability ||
      "未知",
);

const isFavorite = computed(() => theme.isFavorite(nodeId.value));
const canMonitor = computed(
  () =>
    !isLocal.value &&
    currentNode.value?.health?.mode === "agent" &&
    Boolean(currentNode.value?.health?.capture_ready),
);

const overviewCaptures = ref<HistoryCapture[]>([]);
const overviewTotal = ref(0);
const overviewLoading = ref(false);
const activeMonitors = ref<{ job_id: string; status: string; source_label?: string; processed_packets?: number }[]>([]);

function syncTabFromQuery() {
  const q = String(route.query.tab || "");
  if (q === "overview" || q === "monitor" || q === "analysis" || q === "history") {
    activeTab.value = q;
  } else {
    activeTab.value = "overview";
  }
}

function setTab(tab: DetailTab) {
  activeTab.value = tab;
  void router.replace({
    name: "node-detail",
    params: { id: nodeId.value },
    query: tab === "overview" ? {} : { tab },
  });
}

async function syncWorkspaceSource(targetId: string) {
  const mappedSource = targetId === "local" ? "" : targetId;
  if (workspace.sourceNodeId !== mappedSource) {
    await workspace.switchSource(mappedSource);
  } else if (!workspace.capture && workspace.history.items[0] && activeTab.value === "analysis") {
    await workspace.selectCapture(workspace.history.items[0].capture_id, mappedSource);
  }
  if (!isLocal.value) {
    workspace.chooseMonitorNode(targetId);
  }
}

async function loadOverviewData(targetId: string) {
  overviewLoading.value = true;
  try {
    const prefix = targetId === "local" ? "" : `/nodes/${targetId}`;
    const [capRes, monRes] = await Promise.allSettled([
      request<Page<HistoryCapture>>(`${prefix}/captures?limit=6&include_monitors=true`),
      targetId !== "local"
        ? request<{ items: typeof activeMonitors.value }>(`${prefix}/monitor/jobs?limit=5`)
        : Promise.resolve({ items: [] }),
    ]);
    if (nodeId.value !== targetId) return;
    if (capRes.status === "fulfilled") {
      overviewCaptures.value = capRes.value.items;
      overviewTotal.value = capRes.value.total;
    } else {
      overviewCaptures.value = [];
      overviewTotal.value = 0;
    }
    if (monRes.status === "fulfilled") {
      activeMonitors.value = monRes.value.items;
    } else {
      activeMonitors.value = [];
    }
  } finally {
    if (nodeId.value === targetId) overviewLoading.value = false;
  }
}

watch(
  () => route.query.tab,
  () => syncTabFromQuery(),
  { immediate: true },
);

watch(
  nodeId,
  async (id) => {
    await loadOverviewData(id);
    if (activeTab.value === "analysis" || activeTab.value === "history") {
      await syncWorkspaceSource(id);
    }
  },
  { immediate: true },
);

watch(activeTab, async (tab) => {
  if (tab === "analysis" || tab === "history") {
    await syncWorkspaceSource(nodeId.value);
  }
});

function navigateRelative(offset: number) {
  const list = allSelectableNodes.value;
  if (list.length < 2 || currentIndex.value < 0) return;
  const next = list[(currentIndex.value + offset + list.length) % list.length];
  if (next) void router.push({ name: "node-detail", params: { id: next.id } });
}

function selectNode(event: Event) {
  const target = (event.target as HTMLSelectElement).value;
  if (target && target !== nodeId.value) {
    void router.push({ name: "node-detail", params: { id: target } });
  }
}

async function openCaptureInAnalysis(captureId: string, kind?: "capture" | "monitor") {
  activeTab.value = "analysis";
  await workspace.selectCapture(captureId, isLocal.value ? "" : nodeId.value, kind);
}

async function openMonitorJob(jobId: string) {
  activeTab.value = "analysis";
  await workspace.selectCapture(jobId, isLocal.value ? "" : nodeId.value, "monitor");
}

function handleKeyboard(event: KeyboardEvent) {
  const target = event.target as HTMLElement | null;
  const isEditable =
    target &&
    (target.tagName === "INPUT" ||
      target.tagName === "TEXTAREA" ||
      target.tagName === "SELECT" ||
      target.isContentEditable);
  if (isEditable || event.ctrlKey || event.metaKey) return;
  if (event.key === "[") {
    event.preventDefault();
    navigateRelative(-1);
  } else if (event.key === "]") {
    event.preventDefault();
    navigateRelative(1);
  }
}

onMounted(() => {
  window.scrollTo({ top: 0 });
  window.addEventListener("keydown", handleKeyboard);
  void workspace.loadNodes(false).catch(() => {});
});

onUnmounted(() => {
  window.removeEventListener("keydown", handleKeyboard);
});

const detailNodeHealth = computed(() =>
  isLocal.value ? health.value : currentNode.value?.health || null,
);

const appVersion = __MONITOR_VERSION__;
</script>

<template>
  <div class="detail-page">
    <!-- 顶部详情导航（仿 Komari InstanceDetail） -->
    <div class="detail-top-bar">
      <button
        type="button"
        class="back-btn"
        aria-label="返回节点首页"
        @click="router.push({ name: 'home' })"
      >
        <Icon name="arrow-left" :size="17" />
      </button>

      <div class="detail-title-group">
        <h1>{{ nodeTitle }}</h1>
        <span class="status-badge" :class="isOnline ? 'online' : 'offline'">
          <i class="status-dot" :class="{ offline: !isOnline }" />
          {{ statusLabel }}
        </span>
        <span class="transport-badge">
          {{ isLocal ? "LOCAL" : (currentNode?.transport || "http").toUpperCase() }}
        </span>
      </div>

      <div class="detail-controls">
        <div class="switcher-box">
          <button
            type="button"
            class="switch-icon-btn"
            :class="{ fav: isFavorite }"
            :title="isFavorite ? '取消收藏' : '收藏节点'"
            @click="theme.toggleFavorite(nodeId)"
          >
            <Icon name="star" :size="15" />
          </button>
          <button
            type="button"
            class="switch-icon-btn"
            :disabled="allSelectableNodes.length < 2"
            title="上一个节点 ([)"
            @click="navigateRelative(-1)"
          >
            <Icon name="chevron-left" :size="15" />
          </button>
          <select
            :value="nodeId"
            aria-label="切换节点"
            class="node-select"
            @change="selectNode"
          >
            <option
              v-for="item in allSelectableNodes"
              :key="item.id"
              :value="item.id"
            >
              {{ item.name }}
            </option>
          </select>
          <button
            type="button"
            class="switch-icon-btn"
            :disabled="allSelectableNodes.length < 2"
            title="下一个节点 (])"
            @click="navigateRelative(1)"
          >
            <Icon name="chevron" :size="15" />
          </button>
        </div>

        <button
          type="button"
          class="button small"
          @click="router.push({ name: 'admin-nodes' })"
        >
          <Icon name="settings" :size="14" />后台配置
        </button>
      </div>
    </div>

    <!-- 详情二级分段 Tabs -->
    <div class="detail-tabs-bar" role="tablist" aria-label="节点详情视图">
      <button
        type="button"
        role="tab"
        class="detail-tab-btn"
        :class="{ active: activeTab === 'overview' }"
        :aria-selected="activeTab === 'overview'"
        @click="setTab('overview')"
      >
        <Icon name="dashboard" :size="14" />节点概览
      </button>
      <button
        type="button"
        role="tab"
        class="detail-tab-btn"
        :class="{ active: activeTab === 'monitor' }"
        :aria-selected="activeTab === 'monitor'"
        @click="setTab('monitor')"
      >
        <Icon name="pulse" :size="14" />持续监控
      </button>
      <button
        type="button"
        role="tab"
        class="detail-tab-btn"
        :class="{ active: activeTab === 'analysis' }"
        :aria-selected="activeTab === 'analysis'"
        @click="setTab('analysis')"
      >
        <Icon name="chart" :size="14" />流量分析
      </button>
      <button
        type="button"
        role="tab"
        class="detail-tab-btn"
        :class="{ active: activeTab === 'history' }"
        :aria-selected="activeTab === 'history'"
        @click="setTab('history')"
      >
        <Icon name="history" :size="14" />历史批次
      </button>
    </div>

    <div v-if="error || connectionError" class="notice error" role="alert">
      <span>{{ error || connectionError }}</span>
    </div>

    <!-- 节点不存在提示 -->
    <section v-if="!isLocal && !currentNode && !loading" class="panel empty-panel">
      <h2>未找到该节点</h2>
      <p>节点可能已被移除登记或尚未完成加载。</p>
      <button type="button" class="button primary" @click="router.push({ name: 'home' })">
        返回节点列表
      </button>
    </section>

    <!-- TAB 1: 节点概览 -->
    <template v-else-if="activeTab === 'overview'">
      <div class="overview-kpis">
        <article class="metric-card kpi-glass">
          <div class="kpi-head">
            <span>运行状态</span>
            <Icon name="wifi" :size="18" class="kpi-icon" />
          </div>
          <div class="kpi-val">{{ statusLabel }}</div>
          <div class="kpi-sub">
            {{ isLocal ? "本地解析工作区" : currentNode?.checked_at ? date(currentNode.checked_at) + " 检查" : "等待健康检查" }}
          </div>
        </article>

        <article class="metric-card kpi-glass">
          <div class="kpi-head">
            <span>采集与解析</span>
            <Icon name="cpu" :size="18" class="kpi-icon" />
          </div>
          <div class="kpi-val">
            {{ detailNodeHealth?.capture_ready ? "采集就绪" : detailNodeHealth?.analysis_ready ? "解析就绪" : "待检查" }}
          </div>
          <div class="kpi-sub">
            TShark {{ detailNodeHealth?.tshark?.version || (detailNodeHealth?.analysis_ready ? "可用" : "不可用") }}
          </div>
        </article>

        <article class="metric-card kpi-glass">
          <div class="kpi-head">
            <span>历史批次</span>
            <Icon name="database" :size="18" class="kpi-icon" />
          </div>
          <div class="kpi-val">{{ number(isLocal ? history.total : overviewTotal) }}<small>批</small></div>
          <div class="kpi-sub">
            {{ overviewCaptures[0]?.filename || "暂无抓包记录" }}
          </div>
        </article>

        <article class="metric-card kpi-glass">
          <div class="kpi-head">
            <span>监控状态</span>
            <Icon name="pulse" :size="18" class="kpi-icon" />
          </div>
          <div class="kpi-val">
            {{
              activeMonitors.some((m) => m.status === "running")
                ? "实时运行中"
                : isLocal
                  ? "离线导入模式"
                  : "空闲"
            }}
          </div>
          <div class="kpi-sub">
            {{
              activeMonitors[0]?.processed_packets != null
                ? `已采集 ${number(activeMonitors[0].processed_packets)} 包`
                : canMonitor
                  ? "支持持续分段监控"
                  : "查看历史抓包数据"
            }}
          </div>
        </article>
      </div>

      <div class="overview-grid">
        <!-- 节点环境与配置摘要（只读展示，修改在后台） -->
        <section class="panel info-card">
          <div class="panel-header">
            <div>
              <h2>节点信息与运行环境</h2>
              <p>只读状态概览，登记与策略配置请前往后台管理</p>
            </div>
            <button
              type="button"
              class="button small"
              @click="router.push({ name: 'admin-nodes' })"
            >
              管理节点
            </button>
          </div>
          <div class="spec-grid">
            <div class="spec-tile">
              <span class="spec-k">节点标识</span>
              <strong class="spec-v mono">{{ nodeId }}</strong>
            </div>
            <div class="spec-tile">
              <span class="spec-k">接入地址 / 模式</span>
              <strong class="spec-v">
                {{
                  isLocal
                    ? "本地 Panel 服务"
                    : currentNode?.transport === "wss"
                      ? "WSS 主动隧道"
                      : currentNode?.base_url || "—"
                }}
              </strong>
            </div>
            <div class="spec-tile">
              <span class="spec-k">软件版本</span>
              <strong class="spec-v">
                {{ isLocal ? `Panel v${appVersion}` : `Agent ${currentNode?.agent_version || "未知"}` }}
              </strong>
            </div>
            <div class="spec-tile">
              <span class="spec-k">抓包上限</span>
              <strong class="spec-v">
                {{
                  detailNodeHealth?.limits?.max_upload_bytes
                    ? bytes(detailNodeHealth.limits.max_upload_bytes)
                    : "默认配额"
                }}
              </strong>
            </div>
          </div>
          <div v-if="currentNode?.error" class="notice warning err-inline">
            <Icon name="alert" :size="16" />
            <span>{{ currentNode.error }}</span>
          </div>
        </section>

        <!-- 最近采集批次快速入口 -->
        <section class="panel info-card">
          <div class="panel-header">
            <div>
              <h2>最近采集与分析批次</h2>
              <p>点击任意记录直接进入流量分析视图</p>
            </div>
            <button type="button" class="text-button" @click="setTab('history')">
              查看全部<Icon name="arrow" :size="14" />
            </button>
          </div>

          <div v-if="overviewLoading" class="loading-box">正在加载批次…</div>
          <div v-else-if="!overviewCaptures.length" class="empty-inline">
            <p>该节点暂无已完成的抓包批次。</p>
            <button
              type="button"
              class="button small primary"
              @click="router.push({ name: isLocal ? 'admin-tasks' : 'admin-nodes' })"
            >
              {{ isLocal ? "前往后台导入抓包" : "前往后台发起采集" }}
            </button>
          </div>
          <ul v-else class="recent-capture-list">
            <li v-for="cap in overviewCaptures" :key="cap.capture_id">
              <button
                type="button"
                class="recent-cap-btn"
                @click="openCaptureInAnalysis(cap.capture_id, cap.analysis_kind)"
              >
                <div class="cap-left">
                  <Icon name="file" :size="17" />
                  <div class="cap-meta">
                    <strong>{{ cap.filename }}</strong>
                    <small>{{ date(cap.created_at) }} · {{ cap.source_label || "采集记录" }}</small>
                  </div>
                </div>
                <div class="cap-right">
                  <strong>{{ bytes(cap.total_byte_count) }}</strong>
                  <small>{{ number(cap.total_packet_count) }} 包</small>
                </div>
              </button>
            </li>
          </ul>
        </section>
      </div>
    </template>

    <!-- TAB 2: 持续监控 -->
    <template v-else-if="activeTab === 'monitor'">
      <MonitorView
        v-if="canMonitor"
        :key="nodeId"
        :api-prefix="`/nodes/${nodeId}`"
        @deploy="router.push({ name: 'admin-nodes' })"
        @open-capture="openCaptureInAnalysis($event)"
        @open-monitor="openMonitorJob"
      />
      <section v-else class="panel empty-panel">
        <Icon name="pulse" :size="30" />
        <h2>{{ isLocal ? "本地面板仅支持离线分析" : "该节点暂不支持持续监控" }}</h2>
        <p>
          {{
            isLocal
              ? "持续实时抓包监控运行在远程 Agent 节点上。你可以切换到流量分析查看本地导入文件，或在后台登记 Agent 节点。"
              : "请确认该 Agent 节点在线且 dumpcap 与采集网卡配置就绪。"
          }}
        </p>
        <div class="empty-actions">
          <button type="button" class="button" @click="setTab('analysis')">
            查看流量分析
          </button>
          <button
            type="button"
            class="button primary"
            @click="router.push({ name: 'admin-nodes' })"
          >
            前往节点管理
          </button>
        </div>
      </section>
    </template>

    <!-- TAB 3: 流量分析 -->
    <template v-else-if="activeTab === 'analysis'">
      <AnalysisView />
    </template>

    <!-- TAB 4: 历史批次 -->
    <template v-else-if="activeTab === 'history'">
      <HistoryView />
    </template>
  </div>
</template>

<style scoped>
.detail-page {
  max-width: 1320px;
  margin: 0 auto;
  padding: 18px 20px 44px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.detail-top-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}

.back-btn {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  display: grid;
  place-items: center;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(12px);
}

:global(.dark) .back-btn {
  background: var(--glass-dark-control);
  border-color: var(--glass-dark-border);
}

.back-btn:hover {
  border-color: var(--glass-accent);
}

.detail-title-group {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 9px;
  min-width: 0;
}

.detail-title-group h1 {
  font-size: 20px;
  font-weight: 700;
  margin: 0;
}

.status-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
}

.status-badge.online {
  background: rgba(16, 185, 129, 0.16);
  color: #047857;
}

:global(.dark) .status-badge.online {
  color: #34d399;
}

.status-badge.offline {
  background: rgba(244, 63, 94, 0.15);
  color: #be123c;
}

:global(.dark) .status-badge.offline {
  color: #fda4af;
}

.transport-badge {
  font-size: 10.5px;
  font-weight: 700;
  padding: 3px 8px;
  border-radius: 6px;
  background: rgba(100, 116, 139, 0.15);
}

.detail-controls {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-left: auto;
}

.switcher-box {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 3px;
  border-radius: 10px;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(12px);
}

:global(.dark) .switcher-box {
  background: var(--glass-dark-control);
  border-color: var(--glass-dark-border);
}

.switch-icon-btn {
  width: 28px;
  height: 28px;
  border-radius: 7px;
  display: grid;
  place-items: center;
}

.switch-icon-btn:hover:not(:disabled) {
  background: rgba(148, 163, 184, 0.18);
}

.switch-icon-btn.fav {
  color: #f59e0b;
}

.node-select {
  height: 28px;
  border: 0;
  background: transparent;
  font-size: 12.5px;
  font-weight: 600;
  padding: 0 8px;
  max-width: 190px;
  color: inherit;
}

.detail-tabs-bar {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px;
  border-radius: 12px;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(14px);
  width: max-content;
  max-width: 100%;
  overflow-x: auto;
}

:global(.dark) .detail-tabs-bar {
  background: var(--glass-dark-control);
  border-color: var(--glass-dark-border);
}

.detail-tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 13px;
  border-radius: 8px;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--glass-light-muted-text);
  white-space: nowrap;
  transition: background-color 0.16s ease, color 0.16s ease;
}

:global(.dark) .detail-tab-btn {
  color: var(--glass-dark-muted-text);
}

.detail-tab-btn.active {
  background: rgba(255, 255, 255, 0.92);
  color: #059669;
  font-weight: 600;
  box-shadow: 0 2px 8px -2px rgba(15, 23, 42, 0.12);
}

:global(.dark) .detail-tab-btn.active {
  background: rgba(255, 255, 255, 0.12);
  color: #34d399;
}

.overview-kpis {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 14px;
}

.kpi-glass {
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.kpi-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  opacity: 0.78;
}

.kpi-icon {
  opacity: 0.5;
}

.kpi-val {
  font-size: 22px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}

.kpi-val small {
  font-size: 12px;
  margin-left: 4px;
  font-weight: 500;
  opacity: 0.75;
}

.kpi-sub {
  font-size: 11.5px;
  opacity: 0.72;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.overview-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.info-card {
  padding-bottom: 18px;
}

.spec-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  padding: 0 20px;
}

.spec-tile {
  background: rgba(148, 163, 184, 0.1);
  border-radius: 10px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

:global(.dark) .spec-tile {
  background: rgba(255, 255, 255, 0.05);
}

.spec-k {
  font-size: 11px;
  opacity: 0.7;
}

.spec-v {
  font-size: 13px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.spec-v.mono {
  font-family: Consolas, monospace;
  font-size: 12px;
}

.err-inline {
  margin: 14px 20px 0;
}

.recent-capture-list {
  list-style: none;
  margin: 0;
  padding: 0 14px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.recent-cap-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 12px;
  border-radius: 10px;
  background: rgba(148, 163, 184, 0.08);
  text-align: left;
  transition: background-color 0.15s ease;
}

:global(.dark) .recent-cap-btn {
  background: rgba(255, 255, 255, 0.04);
}

.recent-cap-btn:hover {
  background: rgba(16, 185, 129, 0.12);
}

.cap-left {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.cap-meta {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.cap-meta strong,
.cap-right strong {
  font-size: 12.5px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cap-meta small,
.cap-right small {
  font-size: 11px;
  opacity: 0.7;
}

.cap-right {
  text-align: right;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
}

.loading-box,
.empty-inline {
  padding: 24px 20px;
  text-align: center;
  font-size: 13px;
  opacity: 0.78;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}

.empty-panel {
  padding: 44px 24px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}

.empty-panel p {
  max-width: 440px;
  font-size: 13px;
  opacity: 0.75;
}

.empty-actions {
  display: flex;
  gap: 10px;
  margin-top: 6px;
}

@media (max-width: 960px) {
  .overview-kpis {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .overview-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 600px) {
  .detail-page {
    padding: 14px 14px 32px;
  }
  .overview-kpis,
  .spec-grid {
    grid-template-columns: 1fr;
  }
}
</style>
