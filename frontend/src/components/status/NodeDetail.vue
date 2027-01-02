<script setup lang="ts">
import { useEventListener } from "@vueuse/core";
import { computed, defineAsyncComponent, shallowRef } from "vue";
import { useRouter } from "vue-router";
import { batchLabel, captureStatus, describeNode, localImport, panelId, type NodeSnapshot } from "@/composables/useNodeStatus";
import type { detailTab } from "@/router/names";
import { useThemeStore } from "@/stores/theme";
import type { HistoryCapture, NodeInfo } from "@/types";
import { bytes, date, number } from "@/utils/format";
import { monitorStates } from "@/utils/labels";
import InfoHint from "@/components/common/InfoHint.vue";
import Icon from "@/components/common/AppIcon.vue";
import NodeTrend from "./NodeTrend.vue";
import StorageMeters from "./StorageMeters.vue";

const NodeWorkspace = defineAsyncComponent(() => import("./NodeWorkspace.vue"));
type DetailTab = ReturnType<typeof detailTab>;
const props = defineProps<{
  node: NodeInfo;
  nodes: NodeInfo[];
  tab: DetailTab;
  snapshot?: NodeSnapshot;
}>();
const router = useRouter();
const theme = useThemeStore();
const nodeId = computed(() => props.node.node_id);
const card = computed(() => describeNode(props.node));
const isLocal = computed(() => nodeId.value === panelId);
const query = computed(() => isLocal.value ? {} : { node: nodeId.value });
const isFavorite = computed(() => theme.isFavorite(nodeId.value));
const canMonitor = computed(() => !isLocal.value && props.node.health?.mode === "agent" && props.node.health.capture_ready);
const recent = computed(() => props.snapshot?.history?.items ?? []);
const tabs = [
  { key: "overview", label: "节点概览", icon: "dashboard" },
  { key: "monitor", label: "持续监控", icon: "pulse" },
  { key: "analysis", label: "流量分析", icon: "chart" },
  { key: "history", label: "历史批次", icon: "history" },
] as const;
const initialCapture = shallowRef<HistoryCapture>();

function recentSource(batch: HistoryCapture) {
  if (batch.analysis_kind !== "monitor") return batch.source_label;
  const active = props.snapshot?.monitor;
  if (active?.job_id === batch.capture_id) return monitorStates[active.status];
  if (batch.monitor_status === "completed" || batch.monitor_status === "interrupted")
    return monitorStates[batch.monitor_status];
  return batch.interface;
}

function setTab(tab: DetailTab, capture?: HistoryCapture) {
  initialCapture.value = capture;
  void router.replace({ query: tab === "overview" ? {} : { tab } });
}

function selectNode(id: string) {
  if (id !== nodeId.value) void router.push({ name: "detail", params: { nodeId: id } });
}

function navigateRelative(offset: number) {
  const index = props.nodes.findIndex(item => item.node_id === nodeId.value);
  const next = props.nodes[(index + offset + props.nodes.length) % props.nodes.length];
  if (next) selectNode(next.node_id);
}

useEventListener(window, "keydown", event => {
  const target = event.target as HTMLElement | null;
  if (event.ctrlKey || event.metaKey || event.altKey || target?.isContentEditable ||
      target?.closest("input, textarea, select, [role=dialog]")) return;
  if (event.key === "[" || event.key === "]") {
    event.preventDefault();
    navigateRelative(event.key === "[" ? -1 : 1);
  }
});
</script>

<template>
  <div class="detail-page">
    <div class="detail-top-bar">
      <RouterLink to="/" class="back-btn" aria-label="返回节点首页">
        <Icon name="arrow-left" :size="19" />
      </RouterLink>
      <div class="detail-title-group">
        <h1>{{ node.name }}</h1>
        <span v-if="!isLocal" class="status-badge" :class="card.online ? 'online' : 'offline'">
          <i class="status-dot" :class="{ offline: !card.online }" />
          {{ card.status }}
        </span>
        <span v-if="!isLocal" class="transport-badge">{{ card.transportLabel }}</span>
      </div>

      <div v-if="!isLocal || nodes.length > 1 || card.analysisReady" class="detail-controls">
        <div v-if="!isLocal || nodes.length > 1" class="switcher-box">
          <button v-if="!isLocal" type="button" class="switch-icon-btn" :class="{ fav: isFavorite }" :aria-pressed="isFavorite"
            :title="isFavorite ? '取消收藏' : '收藏节点'" @click="theme.toggleFavorite(nodeId)">
            <Icon name="star" :size="17" :fill="isFavorite ? 'currentColor' : 'none'" />
          </button>
          <button type="button" class="switch-icon-btn" :disabled="nodes.length < 2"
            title="上一个节点 ([)" @click="navigateRelative(-1)">
            <Icon name="chevron-left" :size="17" />
          </button>
          <select :value="nodeId" aria-label="切换节点" class="node-select"
            @change="selectNode(($event.target as HTMLSelectElement).value)">
            <option v-for="item in nodes" :key="item.node_id" :value="item.node_id">{{ item.name }}</option>
          </select>
          <button type="button" class="switch-icon-btn" :disabled="nodes.length < 2"
            title="下一个节点 (])" @click="navigateRelative(1)">
            <Icon name="chevron" :size="17" />
          </button>
        </div>
        <RouterLink v-if="isLocal && card.analysisReady" class="button small primary" :to="localImport">
          <Icon name="upload" :size="16" />导入抓包文件
        </RouterLink>
      </div>
    </div>

    <div class="detail-tabs-bar" role="tablist" aria-label="节点详情视图">
      <button v-for="item in tabs" :key="item.key" type="button" role="tab" class="detail-tab-btn"
        :disabled="!card.online && item.key !== 'overview'"
        :class="{ active: tab === item.key }" :aria-selected="tab === item.key" @click="setTab(item.key)">
        <Icon :name="item.icon" :size="16" />{{ item.label }}
      </button>
    </div>
    <section v-if="!card.online" class="panel empty-panel">
      <p class="danger-text" role="alert">{{ card.error || "节点暂不可用，等待下一次健康检查。" }}</p>
      <p>{{ card.addressLabel }} · 上次检查 {{ date(node.checked_at) }}</p>
    </section>

    <template v-else-if="tab === 'overview'">
      <div class="glass-pane detail-section overview">
        <section class="summary">
          <h2>{{ isLocal ? "本地解析" : "采集与解析" }}</h2>
          <dl>
            <template v-if="!isLocal">
              <dt>采集状态</dt>
              <dd :class="{ 'danger-text': snapshot?.monitorError || snapshot?.monitor?.status === 'paused' }">
                {{ captureStatus(card.captureReady, snapshot) }}
                <template v-if="snapshot?.monitorError"> · {{ snapshot.monitorError }}</template>
                <template v-else-if="snapshot?.monitor?.source_label"> · {{ snapshot.monitor.source_label }}</template>
              </dd>
              <dt>上次检查</dt><dd>{{ date(node.checked_at) }}</dd>
              <dt>节点标识</dt><dd>{{ nodeId }}</dd>
              <dt>接入地址</dt><dd>{{ node.transport === "wss" ? card.addressLabel : node.base_url || "—" }}</dd>
            </template>
            <dt>软件版本</dt>
            <dd :title="node.agent_build || ''">{{ isLocal ? "Panel " + card.versionLabel : "Agent " + (node.agent_version || "—") }}</dd>
            <dt>TShark</dt>
            <dd>{{ card.tsharkVersion || (card.analysisReady == null ? "—" : card.analysisReady ? "就绪" : "未就绪") }}</dd>
            <dt>{{ isLocal ? "上传上限" : "抓包上限" }}</dt><dd>{{ card.maxBytesLabel }}</dd>
          </dl>
          <p v-if="!isLocal && card.error" role="alert" class="danger-text">{{ card.error }}</p>
          <div class="detail-title">
            <h2>存储用量</h2>
            <RouterLink class="text-button" :to="{ name: 'storage', query }">存储策略<Icon name="arrow" :size="14" /></RouterLink>
          </div>
          <StorageMeters :snapshot="snapshot" />
        </section>

        <section class="recent">
          <div class="detail-title">
            <h2>最近批次
              <InfoHint label="批次统计说明">显示最近五条记录。监控累计值来自已解析发布的分段，旧版节点显示可查量。选择记录可查看分析。</InfoHint>
            </h2>
            <button type="button" class="text-button" @click="setTab('history')">
              查看全部 <span v-if="snapshot?.history?.total != null">{{ number(snapshot.history.total) }}</span>
              <Icon name="arrow" :size="14" />
            </button>
          </div>
          <p v-if="!snapshot" class="status-muted" role="status">正在加载批次…</p>
          <p v-else-if="snapshot.historyError" class="danger-text" role="alert">批次读取失败 · {{ snapshot.historyError }}</p>
          <div v-else-if="!recent.length" class="status-muted">
            暂无抓包批次
            <RouterLink v-if="!isLocal" class="text-button" :to="{ name: 'nodes', query }">发起采集</RouterLink>
          </div>
          <ul v-else class="recent-capture-list">
            <li v-for="cap in recent" :key="cap.capture_id">
              <button type="button" class="recent-cap-btn" @click="setTab('analysis', cap)">
                <div class="cap-left">
                  <Icon :name="cap.analysis_kind === 'monitor' ? 'pulse' : 'file'" :size="17" />
                  <div class="cap-meta">
                    <strong>{{ cap.filename }}</strong>
                    <small>{{ date(cap.created_at) }}<template v-if="recentSource(cap)"> · {{ recentSource(cap) }}</template></small>
                  </div>
                </div>
                <div class="cap-right">
                  <strong>{{ cap.analysis_kind === 'monitor' ? batchLabel(cap) + ' ' : '' }}{{ bytes(cap.total_byte_count) }}</strong>
                  <small>{{ number(cap.total_packet_count) }} 包</small>
                </div>
              </button>
            </li>
          </ul>
        </section>
      </div>

      <NodeTrend v-if="recent[0]" :key="recent[0].capture_id" :node-id="nodeId" :capture="recent[0]" />
    </template>

    <section v-else-if="tab === 'monitor' && !canMonitor" class="panel empty-panel">
      <h2>{{ isLocal ? "本地面板仅支持离线分析" : "该节点暂不支持持续监控" }}</h2>
      <p v-if="!isLocal">请确认节点的 dumpcap 和采集网卡已就绪。</p>
      <div class="empty-actions">
        <button type="button" class="button" @click="setTab('analysis')">查看流量分析</button>
        <RouterLink class="button primary" :to="{ name: 'nodes', query }">前往节点管理</RouterLink>
      </div>
    </section>

    <NodeWorkspace v-else :node="node" :nodes="nodes" :tab="tab" :initial-capture="initialCapture" />
  </div>
</template>

<style scoped>
.detail-page {
  max-width: var(--page-width);
  margin: 0 auto;
  padding: 22px var(--page-padding) 53px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.detail-top-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
}

.back-btn {
  width: 43px;
  height: 43px;
  border-radius: 12px;
  display: grid;
  place-items: center;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(14px);
}

.dark .back-btn {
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
  gap: 11px;
  min-width: 0;
}

.detail-title-group h1 {
  overflow-wrap: anywhere;
  font-size: 24px;
  font-weight: 700;
  margin: 0;
}

.status-badge {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 3px 12px;
  border-radius: 999px;
  font-size: 14px;
  font-weight: 600;
}

.status-badge.online {
  background: rgba(16, 185, 129, 0.16);
  color: #047857;
}

.dark .status-badge.online {
  color: #34d399;
}

.status-badge.offline {
  background: rgba(244, 63, 94, 0.15);
  color: #be123c;
}

.dark .status-badge.offline {
  color: #fda4af;
}

.transport-badge {
  font-size: 13px;
  font-weight: 700;
  padding: 3px 10px;
  border-radius: 7px;
  background: rgba(100, 116, 139, 0.15);
}

.detail-controls {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  margin-left: auto;
}

.switcher-box {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 3px;
  border-radius: 12px;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(14px);
}

.dark .switcher-box {
  background: var(--glass-dark-control);
  border-color: var(--glass-dark-border);
}

.switch-icon-btn {
  width: 34px;
  height: 34px;
  border-radius: 8px;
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
  height: 34px;
  border: 0;
  background: transparent;
  font-size: 15px;
  font-weight: 600;
  padding: 0 10px;
  max-width: min(220px, 38vw);
  color: inherit;
}

.detail-tabs-bar {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px;
  border-radius: 14px;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(17px);
  width: max-content;
  max-width: 100%;
  overflow-x: auto;
}

.dark .detail-tabs-bar {
  background: var(--glass-dark-control);
  border-color: var(--glass-dark-border);
}

.detail-tab-btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 38px;
  padding: 0 16px;
  border-radius: 10px;
  font-size: 15px;
  font-weight: 500;
  color: var(--glass-light-muted-text);
  white-space: nowrap;
  transition: background-color 0.16s ease, color 0.16s ease;
}

.dark .detail-tab-btn {
  color: var(--glass-dark-muted-text);
}

.detail-tab-btn.active {
  background: rgba(255, 255, 255, 0.92);
  color: #059669;
  font-weight: 600;
  box-shadow: 0 2px 10px -2px rgba(15, 23, 42, 0.12);
}

.dark .detail-tab-btn.active {
  background: rgba(255, 255, 255, 0.12);
  color: #34d399;
}

.overview {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.2fr);
  gap: 24px;
  font-size: 14px;
}
.summary { border-right: 1px solid var(--line); padding-right: 24px; }
.summary dl {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 6px 16px;
  margin: 12px 0;
}
.summary dd { margin: 0; }
.summary dt { color: var(--secondary); }
.summary .detail-title { margin-top: 16px; }
.recent > .detail-title { margin-bottom: 12px; }
.recent-capture-list { list-style: none; margin: 0; padding: 0; }
.recent-capture-list li + li { border-top: 1px solid var(--line); }
.recent-cap-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 10px 0;
  text-align: left;
}
.recent-cap-btn:hover { background: var(--selected); }

.cap-left {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.cap-meta {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.cap-meta strong,
.cap-right strong {
  font-size: 15px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cap-meta small,
.cap-right small {
  font-size: 13px;
}

.cap-right {
  text-align: right;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
}

.empty-panel, .empty-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 12px;
}
.empty-panel { padding: 18px; font-size: 14px; overflow-wrap: anywhere; }
.empty-panel h2 { font-size: 16px; }
@media (max-width: 960px) {
  .overview { grid-template-columns: minmax(0, 1fr); gap: 16px; }
  .summary { border: 0; border-bottom: 1px solid var(--line); padding: 0 0 16px; }
}

@media (max-width: 600px) {
  .detail-page { padding: 14px var(--page-padding) 32px; gap: 14px; }
  .detail-title-group { flex: 1; gap: 6px; }
  .detail-title-group h1 { font-size: 19px; }
  .detail-controls { width: 100%; justify-content: space-between; }
  .node-select { max-width: min(220px, calc(100vw - 250px)); padding: 0; font-size: 13px; }
  .switcher-box:only-child .node-select { max-width: min(220px, calc(100vw - 168px)); }
  .detail-tabs-bar { width: 100%; justify-content: space-between; gap: 2px; }
  .detail-tab-btn { padding: 0 5px; font-size: 13px; flex: 1; justify-content: center; }
  .detail-tab-btn svg { display: none; }
  .detail-page .button.small { min-height: 34px; padding-inline: 10px; font-size: 12px; }
  .overview { font-size: 13px; }
  .recent-cap-btn { gap: 6px; }
  .cap-meta small { overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
  .cap-meta strong, .cap-right strong { font-size: 13px; }
  .cap-left { gap: 5px; }
  .cap-right { max-width: 48%; }
}
@media (max-width: 360px) {
  .switch-icon-btn { width: 26px; }
  .node-select { max-width: calc(100vw - 232px); }
}
</style>
