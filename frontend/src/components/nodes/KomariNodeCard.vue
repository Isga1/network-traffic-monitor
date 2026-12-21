<script setup lang="ts">
import { computed } from "vue";
import Icon from "@/components/common/AppIcon.vue";
import { useThemeStore } from "@/stores/theme";
import { bytes, number } from "@/api/index";
import type { HistoryCapture, NodeInfo } from "@/types";

export interface NodeCardSnapshot {
  totalCaptures: number | null;
  latestCapture: HistoryCapture | null;
  activeMonitorLabel: string | null;
  activeMonitorRunning: boolean;
}

export interface DisplayNodeCard {
  id: string;
  isLocal: boolean;
  name: string;
  online: boolean;
  reachability: string;
  transportLabel: string;
  addressLabel: string;
  versionLabel: string;
  checkedAt: string | null;
  error: string | null;
  analysisReady: boolean;
  captureReady: boolean;
  tsharkVersion: string | null;
  maxBytesLabel: string;
  rawNode: NodeInfo | null;
  snapshot?: NodeCardSnapshot;
}

const props = defineProps<{
  card: DisplayNodeCard;
}>();

const emit = defineEmits<{
  click: [];
}>();

const theme = useThemeStore();
const isFavorite = computed(() => theme.isFavorite(props.card.id));

const reachabilityLabels: Record<string, string> = {
  online: "在线",
  offline: "离线",
  timeout: "连接超时",
  unauthorized: "令牌无效",
  invalid: "服务不兼容",
  unknown: "待检查",
};

const statusText = computed(() =>
  props.card.isLocal
    ? props.card.analysisReady ? "在线" : "降级"
    : reachabilityLabels[props.card.reachability] || props.card.reachability,
);

const tsharkShort = computed(() => {
  const ver = props.card.tsharkVersion;
  if (!ver) return props.card.analysisReady ? "可用" : "未安装";
  const match = ver.match(/(\d+\.\d+(?:\.\d+)?)/);
  return match ? `v${match[1]}` : ver.slice(0, 14);
});

const relativeCheckedAt = computed(() => {
  if (!props.card.checkedAt) return props.card.isLocal ? "本地引擎" : "尚未检查";
  const diff = Math.max(0, Math.floor((Date.now() - Date.parse(props.card.checkedAt)) / 1000));
  if (diff < 60) return "刚刚检查";
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
});

const latestPacketsText = computed(() => {
  const latest = props.card.snapshot?.latestCapture;
  if (!latest) return "暂无记录";
  return `${number(latest.total_packet_count)} 包`;
});

const latestBytesText = computed(() => {
  const latest = props.card.snapshot?.latestCapture;
  if (!latest) return "—";
  return bytes(latest.total_byte_count);
});

const captureCountText = computed(() => {
  const total = props.card.snapshot?.totalCaptures;
  if (total == null) return "—";
  return `${number(total)} 批次`;
});

const densityClass = computed(() => `density-${theme.cardSize}`);

function onKeyDown(event: KeyboardEvent) {
  if (event.key !== "Enter" && event.key !== " ") return;
  event.preventDefault();
  emit("click");
}
</script>

<template>
  <article
    class="node-card glass-node-card"
    :class="[densityClass, { offline: !card.online }]"
    role="button"
    tabindex="0"
    :aria-label="`查看节点 ${card.name} 详情`"
    @click="emit('click')"
    @keydown="onKeyDown"
  >
    <!-- 顶部栏：在线状态点 + 名称 + 收藏 + 传输协议 -->
    <div class="card-head">
      <div class="card-title-wrap">
        <span class="pulse-wrap" aria-hidden="true">
          <span class="pulse-dot" :class="card.online ? 'is-online' : 'is-offline'" />
          <span
            v-if="!theme.disableAnimation"
            class="pulse-ring"
            :class="card.online ? 'is-online' : 'is-offline'"
          />
        </span>
        <strong class="card-title" :title="card.name">{{ card.name }}</strong>
        <span
          v-if="card.online && card.error"
          class="card-warn"
          :title="card.error"
        >
          <Icon name="alert" :size="14" />
        </span>
      </div>

      <div class="card-head-right">
        <button
          type="button"
          class="fav-btn"
          :class="{ active: isFavorite }"
          :title="isFavorite ? '取消收藏' : '收藏置顶'"
          :aria-label="isFavorite ? `取消收藏 ${card.name}` : `收藏 ${card.name}`"
          @click.stop="theme.toggleFavorite(card.id)"
          @keydown.stop
        >
          <Icon name="star" :size="14" />
        </button>
        <span class="transport-chip" :class="{ local: card.isLocal, wss: card.transportLabel === 'WSS' }">
          {{ card.transportLabel }}
        </span>
      </div>
    </div>

    <!-- 次级标签行 -->
    <div class="card-pills">
      <span class="meta-pill" :class="card.online ? 'ok' : 'err'">
        {{ statusText }}
      </span>
      <span class="meta-pill">
        {{ card.versionLabel }}
      </span>
      <span v-if="card.snapshot?.activeMonitorRunning" class="meta-pill live">
        <i class="live-dot" />持续监控中
      </span>
      <span v-else-if="card.captureReady" class="meta-pill ok-soft">
        采集就绪
      </span>
      <span v-else-if="card.isLocal" class="meta-pill">
        离线解析中心
      </span>
    </div>

    <!-- 主体指标网格（仿 Komari 2x2 进度指示网格） -->
    <div class="card-body">
      <div class="metrics-2x2">
        <div class="metric-tile">
          <div class="tile-top">
            <span class="tile-label"><Icon name="cpu" :size="13" class="text-sky" />解析引擎</span>
            <span class="tile-val">{{ card.analysisReady ? "就绪" : "不可用" }}</span>
          </div>
          <div class="thin-track">
            <div
              class="thin-fill"
              :class="card.analysisReady ? 'fill-emerald' : 'fill-amber'"
              :style="{ width: card.analysisReady ? '100%' : '22%' }"
            />
          </div>
          <div class="tile-sub" :title="card.tsharkVersion || ''">
            TShark {{ tsharkShort }}
          </div>
        </div>

        <div class="metric-tile">
          <div class="tile-top">
            <span class="tile-label"><Icon name="zap" :size="13" class="text-emerald" />采集能力</span>
            <span class="tile-val">
              {{ card.isLocal ? "上传导入" : card.captureReady ? "就绪" : "受限" }}
            </span>
          </div>
          <div class="thin-track">
            <div
              class="thin-fill"
              :class="card.captureReady || card.isLocal ? 'fill-sky' : 'fill-amber'"
              :style="{ width: card.captureReady ? '100%' : card.isLocal ? '85%' : '25%' }"
            />
          </div>
          <div class="tile-sub">
            {{ card.isLocal ? "PCAP / PCAPNG" : card.captureReady ? "dumpcap 可用" : "仅查看历史" }}
          </div>
        </div>

        <div class="metric-tile">
          <div class="tile-top">
            <span class="tile-label"><Icon name="database" :size="13" class="text-amber" />留存批次</span>
            <span class="tile-val">{{ captureCountText }}</span>
          </div>
          <div class="thin-track">
            <div
              class="thin-fill fill-violet"
              :style="{ width: card.snapshot?.totalCaptures ? '76%' : '12%' }"
            />
          </div>
          <div class="tile-sub" :title="card.snapshot?.latestCapture?.filename || ''">
            {{ card.snapshot?.latestCapture?.filename || "暂无抓包批次" }}
          </div>
        </div>

        <div class="metric-tile">
          <div class="tile-top">
            <span class="tile-label"><Icon name="pulse" :size="13" class="text-violet" />最近流量</span>
            <span class="tile-val">{{ latestBytesText }}</span>
          </div>
          <div class="thin-track">
            <div
              class="thin-fill fill-emerald"
              :style="{ width: card.snapshot?.latestCapture ? '84%' : '10%' }"
            />
          </div>
          <div class="tile-sub">
            {{ latestPacketsText }}
          </div>
        </div>
      </div>

      <!-- 底部三栏胶囊信息 -->
      <div class="bottom-strip">
        <div class="strip-box" :title="card.addressLabel">
          <span class="strip-k">节点地址</span>
          <span class="strip-v">{{ card.addressLabel }}</span>
        </div>
        <div class="strip-box">
          <span class="strip-k">单次上限</span>
          <span class="strip-v">{{ card.maxBytesLabel }}</span>
        </div>
        <div class="strip-box">
          <span class="strip-k">状态更新</span>
          <span class="strip-v">{{ relativeCheckedAt }}</span>
        </div>
      </div>

      <!-- 离线遮罩（仿 Komari 离线毛玻璃层，仍可点击查看历史） -->
      <div v-if="!card.online" class="offline-mask">
        <span class="offline-badge">{{ statusText }}</span>
        <span v-if="card.error" class="offline-reason">{{ card.error }}</span>
        <span class="offline-hint">{{ relativeCheckedAt }} · 点击查看详情</span>
      </div>
    </div>
  </article>
</template>

<style scoped>
.glass-node-card {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 16px 18px;
  border-radius: 16px;
  cursor: pointer;
  overflow: hidden;
  transition: transform 0.2s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.2s ease, background-color 0.2s ease, border-color 0.2s ease;
}

.glass-node-card.density-compact {
  padding: 13px 15px;
  gap: 9px;
}

.glass-node-card.density-large {
  padding: 20px 22px;
  gap: 15px;
}

.glass-node-card:hover {
  transform: translateY(-2px);
}

.glass-node-card:focus-visible {
  outline: 2px solid var(--glass-accent, #10b981);
  outline-offset: 2px;
}

.glass-node-card.offline {
  box-shadow: 0 0 0 1.5px rgba(244, 63, 94, 0.32), var(--glass-light-shadow);
}

:global(.dark) .glass-node-card.offline {
  box-shadow: 0 0 0 1.5px rgba(244, 63, 94, 0.38), var(--glass-dark-shadow);
}

.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.card-title-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  flex: 1;
}

.pulse-wrap {
  position: relative;
  width: 10px;
  height: 10px;
  flex-shrink: 0;
}

.pulse-dot {
  display: block;
  width: 10px;
  height: 10px;
  border-radius: 9999px;
}

.pulse-dot.is-online {
  background: #10b981;
}

.pulse-dot.is-offline {
  background: #f43f5e;
}

.pulse-ring {
  position: absolute;
  inset: 0;
  border-radius: 9999px;
  opacity: 0.65;
  animation: node-ping 2.2s cubic-bezier(0, 0, 0.2, 1) infinite;
}

.pulse-ring.is-online {
  background: #10b981;
}

.pulse-ring.is-offline {
  background: #f43f5e;
}

@keyframes node-ping {
  75%, 100% {
    transform: scale(2.1);
    opacity: 0;
  }
}

.card-title {
  font-size: 14.5px;
  font-weight: 700;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.card-warn {
  color: #f59e0b;
  display: inline-flex;
  flex-shrink: 0;
}

.card-head-right {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}

.fav-btn {
  width: 24px;
  height: 24px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  color: var(--glass-light-muted-text);
  transition: background-color 0.15s ease, color 0.15s ease;
}

:global(.dark) .fav-btn {
  color: var(--glass-dark-muted-text);
}

.fav-btn:hover {
  background: rgba(148, 163, 184, 0.16);
  color: #f59e0b;
}

.fav-btn.active {
  color: #f59e0b;
}

.transport-chip {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.5px;
  padding: 2px 7px;
  border-radius: 6px;
  background: rgba(100, 116, 139, 0.14);
  color: inherit;
}

.transport-chip.local {
  background: rgba(16, 185, 129, 0.16);
  color: #059669;
}

:global(.dark) .transport-chip.local {
  color: #34d399;
}

.transport-chip.wss {
  background: rgba(56, 189, 248, 0.16);
  color: #0284c7;
}

:global(.dark) .transport-chip.wss {
  color: #38bdf8;
}

.card-pills {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-height: 20px;
}

.meta-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 11px;
  line-height: 1.2;
  padding: 3px 8px;
  border-radius: 999px;
  background: rgba(100, 116, 139, 0.11);
  color: var(--glass-light-muted-text);
}

:global(.dark) .meta-pill {
  background: rgba(255, 255, 255, 0.09);
  color: var(--glass-dark-muted-text);
}

.meta-pill.ok {
  background: rgba(16, 185, 129, 0.15);
  color: #047857;
  font-weight: 600;
}

:global(.dark) .meta-pill.ok {
  color: #34d399;
}

.meta-pill.ok-soft {
  background: rgba(14, 165, 233, 0.12);
  color: #0369a1;
}

:global(.dark) .meta-pill.ok-soft {
  color: #7dd3fc;
}

.meta-pill.err {
  background: rgba(244, 63, 94, 0.14);
  color: #be123c;
  font-weight: 600;
}

:global(.dark) .meta-pill.err {
  color: #fda4af;
}

.meta-pill.live {
  background: rgba(16, 185, 129, 0.18);
  color: #047857;
  font-weight: 600;
}

:global(.dark) .meta-pill.live {
  color: #6ee7b7;
}

.live-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: currentColor;
}

.card-body {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.metrics-2x2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 14px;
}

.metric-tile {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.tile-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 4px;
  font-size: 11.5px;
}

.tile-label {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: var(--glass-light-muted-text);
  min-width: 0;
  white-space: nowrap;
}

:global(.dark) .tile-label {
  color: var(--glass-dark-muted-text);
}

.tile-val {
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.thin-track {
  height: 4px;
  border-radius: 999px;
  background: rgba(148, 163, 184, 0.22);
  overflow: hidden;
}

.thin-fill {
  height: 100%;
  border-radius: 999px;
  transition: width 0.35s ease;
}

.fill-emerald { background: linear-gradient(90deg, #10b981, #34d399); }
.fill-sky { background: linear-gradient(90deg, #0ea5e9, #38bdf8); }
.fill-violet { background: linear-gradient(90deg, #8b5cf6, #a78bfa); }
.fill-amber { background: linear-gradient(90deg, #f59e0b, #fbbf24); }

.text-sky { color: #0ea5e9; }
.text-emerald { color: #10b981; }
.text-amber { color: #f59e0b; }
.text-violet { color: #8b5cf6; }

.tile-sub {
  font-size: 11px;
  color: var(--glass-light-muted-text);
  opacity: 0.85;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

:global(.dark) .tile-sub {
  color: var(--glass-dark-muted-text);
}

.bottom-strip {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 6px;
}

.strip-box {
  background: rgba(148, 163, 184, 0.10);
  border-radius: 9px;
  padding: 6px 8px;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

:global(.dark) .strip-box {
  background: rgba(255, 255, 255, 0.05);
}

.strip-k {
  font-size: 10px;
  color: var(--glass-light-muted-text);
  opacity: 0.78;
}

:global(.dark) .strip-k {
  color: var(--glass-dark-muted-text);
}

.strip-v {
  font-size: 11px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.offline-mask {
  position: absolute;
  inset: -4px;
  z-index: 10;
  border-radius: 12px;
  background: rgba(255, 255, 255, 0.42);
  backdrop-filter: blur(3px);
  -webkit-backdrop-filter: blur(3px);
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 5px;
  padding: 12px;
  text-align: center;
}

:global(.dark) .offline-mask {
  background: rgba(8, 12, 22, 0.56);
}

.offline-badge {
  font-size: 13px;
  font-weight: 700;
  color: #e11d48;
}

:global(.dark) .offline-badge {
  color: #fda4af;
}

.offline-reason {
  font-size: 11px;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  opacity: 0.9;
}

.offline-hint {
  font-size: 10.5px;
  opacity: 0.7;
}
</style>
