<script setup lang="ts">
import { computed } from "vue";
import { diskStatus, type describeNode, type NodeSnapshot } from "@/composables/useNodeStatus";
import { useThemeStore } from "@/stores/theme";
import { bytes, date, number } from "@/utils/format";
import Icon from "@/components/common/AppIcon.vue";

const props = defineProps<{ card: ReturnType<typeof describeNode>; snapshot?: NodeSnapshot }>();
const theme = useThemeStore();
const isFavorite = computed(() => theme.isFavorite(props.card.id));
const latest = computed(() => props.snapshot?.history?.items[0]);
const storage = computed(() => props.snapshot?.storage);
const disk = computed(() => storage.value ? ((1 - storage.value.disk.free_ratio) * 100).toFixed(1) + "%" : "");
const diskWarning = computed(() => storage.value && (!storage.value.disk.safe || storage.value.disk.resume_safe === false));
const running = computed(() => props.snapshot?.monitor?.status === "running" ||
  (props.snapshot?.monitorError && latest.value?.monitor_status === "running"));

const tsharkShort = computed(() => {
  const ver = props.card.tsharkVersion;
  if (!ver) return props.card.analysisReady ? "可用" : "待检查";
  const match = ver.match(/(\d+\.\d+(?:\.\d+)?)/);
  return match ? `v${match[1]}` : ver.slice(0, 14);
});

const relativeCheckedAt = computed(() => {
  if (!props.card.checkedAt || !Number.isFinite(Date.parse(props.card.checkedAt))) return props.card.isLocal ? "本地引擎" : "尚未检查";
  const diff = Math.max(0, Math.floor((Date.now() - Date.parse(props.card.checkedAt)) / 1000));
  if (diff < 60) return "刚刚检查";
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
});
</script>

<template>
  <article class="node-tile" :class="`density-${theme.cardSize}`">
    <RouterLink class="status-card glass-pane glass-node-card" :class="{ offline: !card.online }"
      :to="{ name: 'detail', params: { nodeId: card.id } }" :aria-label="`查看${card.name}详情`">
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
          <span class="transport-chip" :class="{ local: card.isLocal, wss: card.transportLabel === 'WSS' }">
            {{ card.transportLabel }}
          </span>
        </div>
      </div>

      <div class="card-pills">
        <span class="meta-pill" :class="card.online ? 'ok' : 'err'">
          {{ card.status }}
        </span>
        <span class="meta-pill">
          {{ card.versionLabel }}
        </span>
        <span v-if="running" class="meta-pill live">
          <i class="live-dot" />持续监控中
        </span>
        <span v-else-if="card.captureReady && card.online" class="meta-pill ok-soft">
          采集就绪
        </span>
        <span v-else-if="card.isLocal" class="meta-pill">
          离线解析中心
        </span>
        <span v-if="snapshot?.storageError" class="meta-pill err" :title="snapshot.storageError">存储状态暂不可用</span>
        <span v-else-if="storage && (!card.isLocal || diskWarning)" class="meta-pill"
          :class="{ err: diskWarning }"
          :title="`原包与预留 ${bytes(storage.usage.accounted_bytes)} / ${bytes(storage.policy.raw_quota_bytes)}`">
          磁盘 {{ disk }}<template v-if="diskWarning"> · {{ diskStatus(storage.disk) }}</template>
        </span>
      </div>

      <div class="card-body">
        <div class="metrics-2x2" :aria-hidden="!card.online">
          <div class="metric-tile">
            <div class="tile-top">
              <span class="tile-label"><Icon name="cpu" :size="15" class="text-sky" />解析引擎</span>
              <span class="tile-val">{{ card.analysisReady ? "就绪" : "不可用" }}</span>
            </div>
            <div class="thin-track" aria-hidden="true">
              <div
                class="thin-fill"
                :class="card.analysisReady ? 'fill-emerald' : 'fill-amber'"
              />
            </div>
            <div class="tile-sub" :title="card.tsharkVersion || ''">
              TShark {{ tsharkShort }}
            </div>
          </div>

          <div class="metric-tile">
            <div class="tile-top">
              <span class="tile-label"><Icon name="zap" :size="15" class="text-emerald" />采集能力</span>
              <span class="tile-val">
                {{ card.isLocal ? (card.analysisReady ? "上传导入" : "不可用") : card.captureReady ? "就绪" : "受限" }}
              </span>
            </div>
            <div class="thin-track" aria-hidden="true">
              <div
                class="thin-fill"
                :class="(card.isLocal ? card.analysisReady : card.captureReady) ? 'fill-sky' : 'fill-amber'"
              />
            </div>
            <div class="tile-sub">
              {{ card.isLocal ? "PCAP / PCAPNG" : card.captureReady ? "dumpcap 可用" : "仅查看历史" }}
            </div>
          </div>

          <div class="metric-tile">
            <div class="tile-top">
              <span class="tile-label"><Icon name="database" :size="15" class="text-amber" />留存批次</span>
              <span class="tile-val">{{ snapshot?.history ? number(snapshot.history.total) + " 批次" : "—" }}</span>
            </div>
            <div class="thin-track" aria-hidden="true">
              <div class="thin-fill fill-violet" :class="{ inactive: !snapshot?.history?.total }" />
            </div>
            <div class="tile-sub" :title="latest?.filename || ''">
              {{ latest?.filename || (snapshot?.historyError ? "批次数据暂不可用" : snapshot ? "暂无抓包批次" : "正在读取…") }}
            </div>
          </div>

          <div class="metric-tile">
            <div class="tile-top">
              <span class="tile-label"><Icon name="pulse" :size="15" class="text-violet" />{{ latest?.analysis_kind === "monitor" ? "监控累计" : "最近流量" }}</span>
              <span class="tile-val">{{ latest ? bytes(latest.total_byte_count) : "—" }}</span>
            </div>
            <div class="thin-track" aria-hidden="true">
              <div class="thin-fill fill-emerald" :class="{ inactive: !latest }" />
            </div>
            <div class="tile-sub">
              {{ latest ? number(latest.total_packet_count) + " 包" : snapshot?.historyError ? "读取失败" : snapshot ? "暂无记录" : "正在读取…" }}
            </div>
          </div>
        </div>

        <div class="bottom-strip" :aria-hidden="!card.online">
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
            <span class="strip-v" :title="date(card.checkedAt)">{{ relativeCheckedAt }}</span>
          </div>
        </div>

        <div v-if="!card.online" class="offline-mask">
          <span class="offline-badge">{{ card.status }}</span>
          <span v-if="card.error" class="offline-reason">{{ card.error }}</span>
          <span class="offline-hint">{{ relativeCheckedAt }} · 点击查看详情</span>
        </div>
      </div>
    </RouterLink>
    <button type="button" class="fav-btn" :class="{ active: isFavorite }" :aria-pressed="isFavorite"
      :title="isFavorite ? '取消收藏' : '收藏置顶'"
      :aria-label="isFavorite ? `取消收藏 ${card.name}` : `收藏 ${card.name}`"
      @click="theme.toggleFavorite(card.id)">
      <Icon name="star" :size="17" :fill="isFavorite ? 'currentColor' : 'none'" />
    </button>
  </article>
</template>

<style scoped>
.node-tile {
  position: relative;
  min-width: 0;
  --inset: 22px;
  transition: transform 0.2s cubic-bezier(0.22, 1, 0.36, 1);
}
.glass-node-card {
  height: 100%;
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 17px;
  padding: var(--inset);
  border-radius: 19px;
  cursor: pointer;
  overflow: hidden;
  transition: box-shadow 0.2s ease, background-color 0.2s ease, border-color 0.2s ease;
}

.density-compact .glass-node-card {
  padding: 16px 18px;
  gap: 11px;
}

.density-large .glass-node-card {
  padding: 24px 26px;
  gap: 18px;
}

.density-compact { --inset: 16px; }
.density-large { --inset: 24px; }

.node-tile:hover .glass-node-card {
  background-color: var(--glass-light-card-hover);
}
.dark .node-tile:hover .glass-node-card {
  background-color: var(--glass-dark-card-hover);
}
@media (hover: hover) and (prefers-reduced-motion: no-preference) {
  html:not(.reduce-motion) .node-tile:hover { transform: translateY(-2px); }
}

.glass-node-card:focus-visible {
  outline: 2px solid var(--glass-accent, #10b981);
  outline-offset: 2px;
}

.glass-node-card.offline {
  box-shadow: 0 0 0 1.5px rgba(244, 63, 94, 0.32), var(--glass-light-shadow);
}

.dark .glass-node-card.offline {
  box-shadow: 0 0 0 1.5px rgba(244, 63, 94, 0.38), var(--glass-dark-shadow);
}

.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.card-title-wrap {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  flex: 1;
}

.pulse-wrap {
  position: relative;
  width: 12px;
  height: 12px;
  flex-shrink: 0;
}

.pulse-dot {
  display: block;
  width: 12px;
  height: 12px;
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
  font-size: 17px;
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
  padding-left: 36px;
  min-height: 30px;
  min-width: 94px;
  justify-content: flex-end;
  display: flex;
  align-items: center;
  gap: 7px;
  flex-shrink: 0;
}

.fav-btn {
  position: absolute;
  top: var(--inset);
  right: calc(var(--inset) + 65px);
  width: 29px;
  height: 29px;
  border-radius: 8px;
  display: grid;
  place-items: center;
  color: var(--glass-light-muted-text);
  transition: background-color 0.15s ease, color 0.15s ease;
}

.dark .fav-btn {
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
  min-width: 54px;
  text-align: center;
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.5px;
  padding: 2px 8px;
  border-radius: 7px;
  background: rgba(100, 116, 139, 0.14);
  color: inherit;
}

.transport-chip.local {
  background: rgba(16, 185, 129, 0.16);
  color: #059669;
}

.dark .transport-chip.local {
  color: #34d399;
}

.transport-chip.wss {
  background: rgba(56, 189, 248, 0.16);
  color: #0284c7;
}

.dark .transport-chip.wss {
  color: #38bdf8;
}

.card-pills {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 7px;
  min-height: 24px;
}

.meta-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  line-height: 1.2;
  padding: 3px 10px;
  border-radius: 999px;
  background: rgba(100, 116, 139, 0.11);
  color: var(--glass-light-muted-text);
}

.dark .meta-pill {
  background: rgba(255, 255, 255, 0.09);
  color: var(--glass-dark-muted-text);
}

.meta-pill.ok {
  background: rgba(16, 185, 129, 0.15);
  color: #047857;
  font-weight: 600;
}

.dark .meta-pill.ok {
  color: #34d399;
}

.meta-pill.ok-soft {
  background: rgba(14, 165, 233, 0.12);
  color: #0369a1;
}

.dark .meta-pill.ok-soft {
  color: #7dd3fc;
}

.meta-pill.err {
  background: rgba(244, 63, 94, 0.14);
  color: #be123c;
  font-weight: 600;
}

.dark .meta-pill.err {
  color: #fda4af;
}

.meta-pill.live {
  background: rgba(16, 185, 129, 0.18);
  color: #047857;
  font-weight: 600;
}

.dark .meta-pill.live {
  color: #6ee7b7;
}

.live-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: currentColor;
}

.card-body {
  flex: 1;
  justify-content: space-between;
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.metrics-2x2 {
  display: grid;
  line-height: 1.35;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px 17px;
}

.metric-tile {
  display: flex;
  flex-direction: column;
  gap: 5px;
  min-width: 0;
}

.tile-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 5px;
  font-size: 14px;
}

.tile-label {
  display: inline-flex;
  flex-shrink: 0;
  align-items: center;
  gap: 5px;
  color: var(--glass-light-muted-text);
  min-width: 0;
  white-space: nowrap;
}

.dark .tile-label {
  color: var(--glass-dark-muted-text);
}

.tile-val {
  overflow: hidden;
  text-overflow: ellipsis;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.thin-track {
  height: 5px;
  border-radius: 999px;
  background: rgba(148, 163, 184, 0.22);
  overflow: hidden;
}

.thin-fill.inactive { width: 12%; }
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
  font-size: 13px;
  color: var(--glass-light-muted-text);
  opacity: 0.85;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.dark .tile-sub {
  color: var(--glass-dark-muted-text);
}

.bottom-strip {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 7px;
}

.strip-box {
  line-height: 1.38;
  background: rgba(148, 163, 184, 0.10);
  border-radius: 11px;
  padding: 7px 10px;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.dark .strip-box {
  background: rgba(255, 255, 255, 0.05);
}

.strip-k {
  font-size: 12px;
  color: var(--glass-light-muted-text);
  opacity: 0.78;
}

.dark .strip-k {
  color: var(--glass-dark-muted-text);
}

.strip-v {
  font-size: 13px;
  font-weight: 600;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.offline-mask {
  position: absolute;
  inset: -5px;
  z-index: 10;
  border-radius: 14px;
  background: rgba(255, 255, 255, 0.42);
  backdrop-filter: blur(3px);
  -webkit-backdrop-filter: blur(3px);
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 14px;
  text-align: center;
}

.dark .offline-mask {
  background: rgba(8, 12, 22, 0.56);
}

.offline-badge {
  font-size: 16px;
  font-weight: 700;
  color: #e11d48;
}

.dark .offline-badge {
  color: #fda4af;
}

.offline-reason {
  font-size: 13px;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  opacity: 0.9;
}

.offline-hint {
  font-size: 13px;
  opacity: 0.7;
}

@media (max-width: 480px) {
  .node-tile { --inset: 15px; }
  .node-tile .glass-node-card { padding: var(--inset); gap: 12px; }
  .tile-top, .strip-v, .tile-sub, .meta-pill { font-size: 12px; }
  .strip-box { padding: 6px; }
  .tile-label { gap: 3px; }
  .tile-label svg { width: 13px; }
  .metrics-2x2 { gap: 12px 10px; }
  .card-title { font-size: 16px; }
}
@media (max-width: 360px) {
  .tile-label svg { display: none; }
  .tile-top { flex-wrap: wrap; }
}
</style>
