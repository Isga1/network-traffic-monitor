<script setup lang="ts">
import { computed } from "vue";
import { batchLabel, captureStatus, diskPercent, diskWarning, type describeNode, type NodeSnapshot } from "@/composables/useNodeStatus";
import { useThemeStore } from "@/stores/theme";
import { bytes, date, number } from "@/utils/format";
import Icon from "@/components/common/AppIcon.vue";

const props = defineProps<{ card: ReturnType<typeof describeNode>; snapshot?: NodeSnapshot }>();
const theme = useThemeStore();
const favorite = computed(() => theme.isFavorite(props.card.id));
const detail = computed(() => ({ name: "detail", params: { nodeId: props.card.id } }));
const latest = computed(() => props.snapshot?.history?.items?.[0]);
const disk = computed(() => props.snapshot?.storage?.disk);
const warning = computed(() => diskWarning(disk.value));
const active = computed(() => props.snapshot?.monitor?.status);
</script>

<template>
  <article class="status-card glass-pane" :class="`density-${theme.cardSize}`" :aria-label="card.name">
    <div class="node-heading">
      <h2>
        <RouterLink class="node-name" :to="detail" :aria-label="`查看${card.name}详情`">
          {{ card.name }}<Icon name="chevron" :size="16" />
        </RouterLink>
      </h2>
      <button type="button" class="favorite" :aria-pressed="favorite"
        :aria-label="favorite ? `取消收藏 ${card.name}` : `收藏 ${card.name}`"
        @click="theme.toggleFavorite(card.id)">
        <Icon name="star" :size="17" :fill="favorite ? 'currentColor' : 'none'" />
      </button>
    </div>

    <div class="node-state">
      <strong :class="card.online ? 'online' : 'danger-text'">
        <i class="status-dot" aria-hidden="true" />
        {{ card.status }}
      </strong>
      <span v-if="card.online" :class="{ 'warning-text': snapshot?.monitorError || active === 'paused' || card.captureReady === false }">
        {{ captureStatus(card.captureReady, snapshot) }}<template v-if="snapshot?.monitorError"> · {{ snapshot.monitorError }}</template>
      </span>
      <span v-else-if="card.checkedAt">上次检查 {{ date(card.checkedAt) }}</span>
    </div>
    <p v-if="card.error" class="danger-text" role="alert">{{ card.error }}</p>

    <template v-if="card.online && snapshot">
      <p v-if="snapshot.historyError" class="danger-text" role="alert">批次读取失败 · {{ snapshot.historyError }}</p>
      <dl v-else-if="latest">
        <dt>{{ batchLabel(latest) }}</dt>
        <dd>{{ bytes(latest.total_byte_count) }} · {{ number(latest.total_packet_count) }} 包</dd>
        <dt>最近批次</dt>
        <dd class="filename" :title="latest.filename">{{ latest.filename }}</dd>
      </dl>
      <p v-else-if="snapshot.history?.total === 0" class="status-muted">暂无抓包批次</p>
      <p v-if="snapshot.storageError" class="danger-text" role="alert">存储状态暂不可用 · {{ snapshot.storageError }}</p>
      <dl v-else>
        <dt>磁盘占用</dt>
        <dd :class="{ 'danger-text': warning }">
          {{ diskPercent(disk) ?? "—" }}<template v-if="warning"> · {{ warning }}</template>
        </dd>
      </dl>
    </template>

    <div class="card-actions">
      <template v-if="card.online">
        <RouterLink :to="{ ...detail, query: { tab: 'history' } }">
          历史批次 <span v-if="snapshot?.history?.total != null">{{ number(snapshot.history.total) }}</span>
        </RouterLink>
        <RouterLink v-if="card.captureReady" :to="{ ...detail, query: { tab: 'monitor' } }">持续监控</RouterLink>
        <RouterLink :to="{ ...detail, query: { tab: 'analysis' } }">流量分析</RouterLink>
      </template>
      <RouterLink v-if="!card.online || !card.captureReady" :to="{ name: 'nodes', query: { node: card.id } }">管理节点</RouterLink>
    </div>
  </article>
</template>

<style scoped>
.status-card {
  position: relative;
  display: flex;
  flex-direction: column;
  --gap: 9px;
  gap: var(--gap);
  min-width: 0;
  padding: 14px 18px 10px;
  overflow-wrap: anywhere;
  font-size: 14px;
  font-variant-numeric: tabular-nums;
}
.density-compact { padding: 10px 14px 6px; --gap: 6px; }
.density-large { padding: 18px 22px 14px; --gap: 12px; }
.node-heading, .node-state, .card-actions, .node-name, .node-state strong {
  display: flex;
  align-items: center;
  gap: 7px;
}
.node-heading { justify-content: space-between; }
.node-name { font-size: 17px; font-weight: 650; }
.node-name svg { flex: none; color: var(--muted); }
.node-name::after { content: ""; position: absolute; inset: 0; border-radius: var(--glass-radius); }
.node-name:focus-visible { outline: none; }
.node-name:focus-visible::after { outline: 2px solid var(--green); outline-offset: 2px; }
.favorite, .card-actions a { position: relative; }
.favorite { display: grid; place-items: center; width: 32px; height: 32px; flex: none; color: var(--muted); }
.favorite[aria-pressed="true"], .favorite:hover { color: var(--warning); }
.node-state, .card-actions { flex-wrap: wrap; gap: 4px 15px; }
.node-state, dt, .filename { color: var(--secondary); }
.online, .card-actions a, .node-name:hover { color: var(--green); }
.status-dot { background: currentColor; }
.warning-text { color: var(--warning); }
dl, dd { margin: 0; }
dl { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: var(--gap) 12px; }
dd { text-align: right; font-weight: 550; }
.filename { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-weight: 400; }
.card-actions { margin-top: auto; padding-top: 6px; border-top: 1px solid var(--line); font-size: 13px; }
.card-actions a { line-height: 32px; font-weight: 550; }
.card-actions a:hover { text-decoration: underline; }
</style>
