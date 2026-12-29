<script setup lang="ts">
import { useEventListener } from "@vueuse/core";
import { computed, defineAsyncComponent, shallowRef } from "vue";
import { useRouter } from "vue-router";
import { describeNode, diskStatus, panelId, type NodeSnapshot } from "@/composables/useNodeStatus";
import type { detailTab } from "@/router/names";
import { useThemeStore } from "@/stores/theme";
import type { HistoryCapture, NodeInfo } from "@/types";
import { bytes, date, number } from "@/utils/format";
import { monitorStates } from "@/utils/labels";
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
const monitor = computed(() => props.snapshot?.monitor);
const monitorLabel = computed(() => {
  if (isLocal.value) return "离线导入模式";
  if (!props.snapshot || props.snapshot.monitorError) return "待检查";
  if (!monitor.value) return "空闲";
  return monitor.value.status === "running" ? "实时运行中" : monitorStates[monitor.value.status];
});
const tabs = [
  { key: "overview", label: "节点概览", icon: "dashboard" },
  { key: "monitor", label: "持续监控", icon: "pulse" },
  { key: "analysis", label: "流量分析", icon: "chart" },
  { key: "history", label: "历史批次", icon: "history" },
] as const;
const initialCapture = shallowRef<HistoryCapture>();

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
        <span class="status-badge" :class="card.online ? 'online' : 'offline'">
          <i class="status-dot" :class="{ offline: !card.online }" />
          {{ card.status }}
        </span>
        <span class="transport-badge">{{ card.transportLabel }}</span>
      </div>

      <div class="detail-controls">
        <div class="switcher-box">
          <button type="button" class="switch-icon-btn" :class="{ fav: isFavorite }" :aria-pressed="isFavorite"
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
        <RouterLink class="button small" :to="{ name: 'nodes', query }">
          <Icon name="settings" :size="16" />后台配置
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
      <Icon name="wifi-off" :size="28" />
      <h2>{{ card.status }}</h2>
      <p>{{ card.error || "节点暂不可用，等待下一次健康检查。" }}</p>
      <p>{{ card.addressLabel }} · 上次检查 {{ date(node.checked_at) }}</p>
      <RouterLink class="button small" :to="{ name: 'nodes', query }">管理节点</RouterLink>
    </section>

    <template v-else-if="tab === 'overview'">
      <div class="overview-kpis">
        <article class="metric-card kpi-glass">
          <div class="kpi-head">运行状态<Icon name="wifi" :size="20" class="kpi-icon" /></div>
          <div class="kpi-val">{{ card.status }}</div>
          <div class="kpi-sub">{{ isLocal ? "本地解析工作区" : node.checked_at ? date(node.checked_at) + " 检查" : "等待健康检查" }}</div>
        </article>
        <article class="metric-card kpi-glass">
          <div class="kpi-head">采集与解析<Icon name="cpu" :size="20" class="kpi-icon" /></div>
          <div class="kpi-val">{{ card.captureReady ? "采集就绪" : card.analysisReady ? "解析就绪" : "解析未就绪" }}</div>
          <div class="kpi-sub" :title="card.tsharkVersion || ''">
            {{ card.tsharkVersion || (card.analysisReady ? "TShark 可用" : "TShark 不可用") }}
          </div>
        </article>
        <article class="metric-card kpi-glass">
          <div class="kpi-head">历史批次<Icon name="database" :size="20" class="kpi-icon" /></div>
          <div class="kpi-val">{{ snapshot?.history ? number(snapshot.history.total) : "—" }}<small>批</small></div>
          <div class="kpi-sub">{{ recent[0]?.filename || (snapshot?.historyError ? "批次读取失败" : snapshot ? "暂无抓包记录" : "正在读取…") }}</div>
        </article>
        <article class="metric-card kpi-glass">
          <div class="kpi-head">监控状态<Icon name="pulse" :size="20" class="kpi-icon" /></div>
          <div class="kpi-val">{{ monitorLabel }}</div>
          <div class="kpi-sub">{{ snapshot?.monitorError || monitor?.source_label || (canMonitor ? "支持持续分段监控" : "查看历史抓包数据") }}</div>
        </article>
      </div>

      <div class="overview-grid">
        <section class="panel info-card">
          <div class="panel-header">
            <div>
              <h2>节点信息与运行环境</h2>
              <p>节点登记与策略配置请前往后台管理</p>
            </div>
            <RouterLink class="button small" :to="{ name: 'nodes', query }">管理节点</RouterLink>
          </div>
          <div class="spec-grid">
            <div class="spec-tile">
              <span class="spec-k">节点标识</span>
              <strong class="spec-v mono" :title="nodeId">{{ nodeId }}</strong>
            </div>
            <div class="spec-tile">
              <span class="spec-k">接入地址 / 模式</span>
              <strong class="spec-v" :title="node.base_url">
                {{ isLocal ? "本地 Panel 服务" : node.transport === "wss" ? card.addressLabel : node.base_url }}
              </strong>
            </div>
            <div class="spec-tile">
              <span class="spec-k">软件版本</span>
              <strong class="spec-v" :title="node.agent_build || ''">
                {{ isLocal ? "Panel " + card.versionLabel : "Agent " + (node.agent_version || "未知") }}
              </strong>
            </div>
            <div class="spec-tile">
              <span class="spec-k">{{ isLocal ? "上传上限" : "抓包上限" }}</span>
              <strong class="spec-v">{{ card.maxBytesLabel }}</strong>
            </div>
          </div>
          <div v-if="card.error" class="notice warning err-inline">
            <Icon name="alert" :size="16" /><span>{{ card.error }}</span>
          </div>
        </section>

        <section class="panel info-card">
          <div class="panel-header">
            <div>
              <h2>最近采集与分析批次</h2>
              <p>点击任意记录查看流量分析</p>
            </div>
            <button type="button" class="text-button" @click="setTab('history')">
              查看全部<Icon name="arrow" :size="14" />
            </button>
          </div>
          <div v-if="!snapshot" class="loading-box">正在加载批次…</div>
          <div v-else-if="snapshot.historyError" class="empty-inline" role="status">{{ snapshot.historyError }}</div>
          <div v-else-if="!recent.length" class="empty-inline">
            <p>该节点暂无已完成的抓包批次。</p>
            <RouterLink class="button small primary" :to="{ name: isLocal ? 'tasks' : 'nodes', query }">
              {{ isLocal ? "前往后台导入抓包" : "前往后台发起采集" }}
            </RouterLink>
          </div>
          <ul v-else class="recent-capture-list">
            <li v-for="cap in recent" :key="cap.capture_id">
              <button type="button" class="recent-cap-btn" @click="setTab('analysis', cap)">
                <div class="cap-left">
                  <Icon :name="cap.analysis_kind === 'monitor' ? 'pulse' : 'file'" :size="17" />
                  <div class="cap-meta">
                    <strong>{{ cap.filename }}</strong>
                    <small>{{ date(cap.created_at) }} · {{ monitorStates[cap.monitor_status || ''] || cap.source_label || "采集记录" }}</small>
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

      <section class="glass-pane detail-section">
        <div class="detail-title">
          <h2><Icon name="hard-drive" :size="18" />存储用量</h2>
          <RouterLink class="text-button" :to="{ name: 'storage', query }">存储策略<Icon name="arrow" :size="14" /></RouterLink>
        </div>
        <StorageMeters :snapshot="snapshot" />
        <div v-if="snapshot?.storage" class="trend-meta status-muted">
          <span>原包文件 {{ bytes(snapshot.storage.usage.used_bytes) }} · 数据库 {{ bytes(snapshot.storage.usage.database_bytes) }}</span>
          <span>磁盘剩余 {{ bytes(snapshot.storage.disk.free_bytes) }}</span>
          <strong :class="{ 'danger-text': !snapshot.storage.disk.safe || snapshot.storage.disk.resume_safe === false }">
            {{ diskStatus(snapshot.storage.disk) }}
          </strong>
        </div>
        <p v-else-if="snapshot?.storageError" class="status-muted">{{ snapshot.storageError }}</p>
      </section>
      <NodeTrend v-if="recent[0]" :key="recent[0].capture_id" :node-id="nodeId" :capture="recent[0]" />
    </template>

    <section v-else-if="tab === 'monitor' && !canMonitor" class="panel empty-panel">
      <Icon name="pulse" :size="30" />
      <h2>{{ isLocal ? "本地面板仅支持离线分析" : "该节点暂不支持持续监控" }}</h2>
      <p>{{ isLocal ? "持续抓包需要远程采集节点，可切换到其他节点或前往后台登记。" : "请确认节点的 dumpcap 和采集网卡已就绪。" }}</p>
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
  gap: 19px;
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

.overview-kpis {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 17px;
}

.kpi-glass {
  padding: 19px 22px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.kpi-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 14px;
  opacity: 0.78;
}

.kpi-icon {
  opacity: 0.5;
}

.kpi-val {
  font-size: 27px;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
}

.kpi-val small {
  font-size: 14px;
  margin-left: 5px;
  font-weight: 500;
  opacity: 0.75;
}

.kpi-sub {
  font-size: 14px;
  opacity: 0.72;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.overview-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 19px;
}

.info-card {
  padding-bottom: 24px;
  margin: 0;
}
.detail-page .button.small {
  font-size: 14px;
  min-height: 40px;
  padding-inline: 15px;
}
.info-card .panel-header {
  padding: 25px 24px 20px;
}
.info-card .panel-header h2 {
  font-size: 17px;
}

.spec-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  padding: 0 24px;
}

.spec-tile {
  background: rgba(148, 163, 184, 0.1);
  border-radius: 12px;
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
}

.dark .spec-tile {
  background: rgba(255, 255, 255, 0.05);
}

.spec-k {
  font-size: 13px;
  opacity: 0.7;
}

.spec-v {
  font-size: 16px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.spec-v.mono {
  font-family: Consolas, monospace;
  font-size: 14px;
}

.err-inline {
  margin: 17px 24px 0;
}

.recent-capture-list {
  list-style: none;
  margin: 0;
  padding: 0 17px;
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.recent-cap-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 12px 14px;
  border-radius: 12px;
  background: rgba(148, 163, 184, 0.08);
  text-align: left;
  transition: background-color 0.15s ease;
}

.dark .recent-cap-btn {
  background: rgba(255, 255, 255, 0.04);
}

.recent-cap-btn:hover {
  background: rgba(16, 185, 129, 0.12);
}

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
  padding: 29px 24px;
  text-align: center;
  font-size: 16px;
  opacity: 0.78;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}

.empty-panel {
  padding: 53px 29px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}

.empty-panel p {
  max-width: 440px;
  font-size: 16px;
  opacity: 0.75;
}

.empty-actions {
  display: flex;
  gap: 12px;
  margin-top: 7px;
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
  .detail-page { padding: 14px var(--page-padding) 32px; gap: 14px; }
  .detail-title-group { flex: 1; gap: 6px; }
  .detail-title-group h1 { font-size: 19px; }
  .detail-controls { width: 100%; justify-content: space-between; }
  .node-select { max-width: calc(100vw - 260px); padding: 0; font-size: 13px; }
  .detail-tabs-bar { width: 100%; justify-content: space-between; gap: 2px; }
  .detail-tab-btn { padding: 0 5px; font-size: 13px; flex: 1; justify-content: center; }
  .detail-tab-btn svg { display: none; }
  .kpi-glass { padding: 14px; gap: 5px; }
  .kpi-val { font-size: 18px; }
  .overview-grid, .overview-kpis { gap: 10px; }
  .spec-grid { padding-inline: 14px; gap: 8px; }
  .spec-v { font-size: 13px; }
  .detail-page .button.small { min-height: 34px; padding-inline: 10px; font-size: 12px; }
  .info-card .panel-header { padding: 16px 14px; gap: 6px; }
  .info-card .panel-header h2 { font-size: 15px; }
  .info-card .panel-header .button { flex-shrink: 0; }
  .recent-cap-btn { gap: 6px; padding: 10px; }
  .cap-meta small { overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
  .cap-meta strong, .cap-right strong { font-size: 13px; }
  .cap-left { gap: 5px; }
  .empty-actions { flex-wrap: wrap; justify-content: center; }
}
@media (max-width: 360px) {
  .switch-icon-btn { width: 26px; }
  .node-select { max-width: calc(100vw - 232px); }
  .spec-grid { grid-template-columns: 1fr; }
  .kpi-val { font-size: 16px; }
}
</style>
