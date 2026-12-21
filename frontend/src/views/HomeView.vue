<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { storeToRefs } from "pinia";
import Icon from "@/components/common/AppIcon.vue";
import KomariNodeCard, {
  type DisplayNodeCard,
  type NodeCardSnapshot,
} from "@/components/nodes/KomariNodeCard.vue";
import { useThemeStore } from "@/stores/theme";
import { useWorkspaceStore } from "@/stores/workspace";
import { bytes, request, type HistoryCapture, type Page } from "@/api/index";

const router = useRouter();
const theme = useThemeStore();
const workspace = useWorkspaceStore();
const { nodes, health, history } = storeToRefs(workspace);

type FilterTab = "all" | "online" | "offline" | "favorite";

const activeFilter = ref<FilterTab>("all");
const searchText = ref("");
const searchExpanded = ref(false);
const searchInputRef = ref<HTMLInputElement | null>(null);

const snapshots = reactive<Record<string, NodeCardSnapshot>>({});
let snapshotAbort: AbortController | null = null;
let refreshTimer: ReturnType<typeof setInterval> | undefined;

const appVersion = __MONITOR_VERSION__;

function formatShortAddress(baseUrl: string, transport?: string) {
  if (transport === "wss") return "WSS 主动隧道";
  try {
    const parsed = new URL(baseUrl);
    return parsed.host || baseUrl;
  } catch {
    return baseUrl || "—";
  }
}

function formatLimitBytes(raw?: number | null) {
  if (!raw || raw <= 0) return "默认上限";
  return bytes(raw);
}

const allCards = computed<DisplayNodeCard[]>(() => {
  const list: DisplayNodeCard[] = [];

  if (theme.showLocalNode) {
    const h = health.value;
    const localLatest = history.value.items[0] || null;
    list.push({
      id: "local",
      isLocal: true,
      name: "本地观测节点",
      online: Boolean(h?.analysis_ready ?? true),
      reachability: h?.analysis_ready ? "online" : "degraded",
      transportLabel: "LOCAL",
      addressLabel: "Panel 本地工作区",
      versionLabel: `v${appVersion}`,
      checkedAt: null,
      error: h && !h.analysis_ready ? h.tshark?.message || "TShark 未就绪" : null,
      analysisReady: Boolean(h?.analysis_ready),
      captureReady: false,
      tsharkVersion: h?.tshark?.version || null,
      maxBytesLabel: formatLimitBytes(h?.limits?.max_upload_bytes),
      rawNode: null,
      snapshot: {
        totalCaptures: history.value.total,
        latestCapture: localLatest,
        activeMonitorLabel: null,
        activeMonitorRunning: false,
      },
    });
  }

  for (const node of nodes.value) {
    const h = node.health as (typeof node.health & {
      limits?: { capture_max_bytes?: number; max_upload_bytes?: number };
    }) | null;
    list.push({
      id: node.node_id,
      isLocal: false,
      name: node.name,
      online: node.reachability === "online",
      reachability: node.reachability,
      transportLabel: (node.transport || "http").toUpperCase(),
      addressLabel: formatShortAddress(node.base_url, node.transport),
      versionLabel: node.agent_version ? `v${node.agent_version}` : "Agent",
      checkedAt: node.checked_at,
      error: node.error,
      analysisReady: Boolean(h?.analysis_ready),
      captureReady: Boolean(h?.capture_ready),
      tsharkVersion: h?.tshark?.version || null,
      maxBytesLabel: formatLimitBytes(
        h?.limits?.capture_max_bytes ?? h?.limits?.max_upload_bytes,
      ),
      rawNode: node,
      snapshot: snapshots[node.node_id],
    });
  }

  return list;
});

const counts = computed(() => {
  const cards = allCards.value;
  return {
    all: cards.length,
    online: cards.filter((c) => c.online).length,
    offline: cards.filter((c) => !c.online).length,
    favorite: cards.filter((c) => theme.isFavorite(c.id)).length,
  };
});

const filteredCards = computed(() => {
  let list = allCards.value;
  if (activeFilter.value === "online") {
    list = list.filter((c) => c.online);
  } else if (activeFilter.value === "offline") {
    list = list.filter((c) => !c.online);
  } else if (activeFilter.value === "favorite") {
    list = list.filter((c) => theme.isFavorite(c.id));
  }

  const kw = searchText.value.trim().toLowerCase();
  if (kw) {
    list = list.filter((c) =>
      [c.name, c.addressLabel, c.versionLabel, c.transportLabel, c.id]
        .join(" ")
        .toLowerCase()
        .includes(kw),
    );
  }

  // Sort: favorites first, then online first, keeping existing relative order
  return [...list].sort((a, b) => {
    const favA = theme.isFavorite(a.id) ? 1 : 0;
    const favB = theme.isFavorite(b.id) ? 1 : 0;
    if (favA !== favB) return favB - favA;
    if (a.online !== b.online) return a.online ? -1 : 1;
    return 0;
  });
});

const gridClass = computed(() => `grid-${theme.cardSize}`);

async function fetchNodeSnapshots() {
  snapshotAbort?.abort();
  const controller = new AbortController();
  snapshotAbort = controller;

  const onlineNodes = nodes.value.filter((n) => n.reachability === "online");
  await Promise.allSettled(
    onlineNodes.map(async (node) => {
      try {
        const [capturesRes, monitorsRes] = await Promise.allSettled([
          request<Page<HistoryCapture>>(
            `/nodes/${node.node_id}/captures?limit=1&include_monitors=true`,
            { signal: controller.signal },
          ),
          request<{ items: { status: string; source_label?: string }[] }>(
            `/nodes/${node.node_id}/monitor/jobs?limit=3`,
            { signal: controller.signal },
          ),
        ]);
        if (controller.signal.aborted) return;

        const capPage = capturesRes.status === "fulfilled" ? capturesRes.value : null;
        const monList = monitorsRes.status === "fulfilled" ? monitorsRes.value.items : [];
        const activeMon = monList.find((m) => m.status === "running" || m.status === "paused");

        snapshots[node.node_id] = {
          totalCaptures: capPage ? capPage.total : snapshots[node.node_id]?.totalCaptures ?? null,
          latestCapture: capPage?.items[0] || snapshots[node.node_id]?.latestCapture || null,
          activeMonitorLabel: activeMon?.source_label || null,
          activeMonitorRunning: activeMon?.status === "running",
        };
      } catch {
        /* ignore background enrichment failure */
      }
    }),
  );
}

watch(
  () => nodes.value.map((n) => `${n.node_id}:${n.reachability}`).join("|"),
  () => {
    void fetchNodeSnapshots();
  },
  { immediate: true },
);

function openCard(card: DisplayNodeCard) {
  void router.push({ name: "node-detail", params: { id: card.id } });
}

function focusSearch() {
  searchExpanded.value = true;
  void nextTick(() => {
    searchInputRef.value?.focus();
  });
}

function clearSearch() {
  searchText.value = "";
  searchExpanded.value = false;
}

function handleKeydown(event: KeyboardEvent) {
  const target = event.target as HTMLElement | null;
  const isEditable =
    target &&
    (target.tagName === "INPUT" ||
      target.tagName === "TEXTAREA" ||
      target.tagName === "SELECT" ||
      target.isContentEditable);

  if (
    (event.key === "/" && !event.ctrlKey && !event.metaKey && !event.altKey && !isEditable) ||
    ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k")
  ) {
    event.preventDefault();
    focusSearch();
  }
}

onMounted(() => {
  window.addEventListener("keydown", handleKeydown);
  // Ensure fresh local history & nodes when arriving home
  if (workspace.sourceNodeId) {
    void workspace.switchSource("");
  }
  void workspace.loadNodes(false).catch(() => {});
  refreshTimer = setInterval(() => {
    void workspace.loadNodes(false).catch(() => {});
  }, 15000);
});

onUnmounted(() => {
  window.removeEventListener("keydown", handleKeydown);
  snapshotAbort?.abort();
  if (refreshTimer) clearInterval(refreshTimer);
});
</script>

<template>
  <div class="home-page">
    <!-- 顶部紧凑筛选/搜索毛玻璃控制栏 -->
    <div class="home-toolbar">
      <div class="filter-tabs" role="tablist" aria-label="节点筛选">
        <button
          v-for="tab in ([
            { key: 'all', label: '全部节点', count: counts.all },
            { key: 'online', label: '在线', count: counts.online },
            { key: 'offline', label: '离线', count: counts.offline },
            { key: 'favorite', label: '收藏', count: counts.favorite },
          ] as const)"
          :key="tab.key"
          role="tab"
          type="button"
          class="filter-tab"
          :class="{ active: activeFilter === tab.key }"
          :aria-selected="activeFilter === tab.key"
          @click="activeFilter = tab.key"
        >
          <span>{{ tab.label }}</span>
          <span class="tab-count">{{ tab.count }}</span>
        </button>
      </div>

      <div class="toolbar-right">
        <div class="density-group" role="group" aria-label="卡片尺寸">
          <button
            v-for="size in ([
              { key: 'compact', label: '紧凑' },
              { key: 'comfortable', label: '适中' },
              { key: 'large', label: '宽松' },
            ] as const)"
            :key="size.key"
            type="button"
            class="density-btn"
            :class="{ active: theme.cardSize === size.key }"
            @click="theme.cardSize = size.key"
          >
            {{ size.label }}
          </button>
        </div>

        <div class="search-wrap" :class="{ expanded: searchExpanded || searchText }">
          <button
            v-if="!searchExpanded && !searchText"
            type="button"
            class="search-trigger"
            title="搜索节点（快捷键 / 或 Ctrl+K）"
            aria-label="搜索节点"
            @click="focusSearch"
          >
            <Icon name="search" :size="15" />
          </button>
          <div v-else class="search-input-box">
            <Icon name="search" :size="14" class="search-icon" />
            <input
              ref="searchInputRef"
              v-model="searchText"
              type="text"
              placeholder="搜索节点名、地址、版本…"
              aria-label="搜索节点"
              @blur="!searchText && (searchExpanded = false)"
              @keydown.esc.prevent="clearSearch"
            />
            <button
              type="button"
              class="search-clear"
              aria-label="清除搜索"
              @mousedown.prevent
              @click="clearSearch"
            >
              <Icon name="close" :size="13" />
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- 节点卡片网格（首页仅展示节点卡片） -->
    <TransitionGroup
      v-if="filteredCards.length"
      :name="theme.disableAnimation ? '' : 'card-fade'"
      tag="section"
      class="cards-grid"
      :class="gridClass"
      aria-label="节点列表"
    >
      <KomariNodeCard
        v-for="card in filteredCards"
        :key="card.id"
        :card="card"
        @click="openCard(card)"
      />
    </TransitionGroup>

    <section v-else class="panel empty-glass">
      <Icon name="server" :size="32" class="empty-ico" />
      <h2>{{ searchText || activeFilter !== "all" ? "没有匹配的节点" : "暂无可用节点" }}</h2>
      <p>
        {{
          searchText || activeFilter !== "all"
            ? "尝试调整筛选条件或清除搜索关键词。"
            : "前往后台管理登记远程采集节点，或开启本地观测节点。"
        }}
      </p>
      <div class="empty-actions">
        <button
          v-if="searchText || activeFilter !== 'all'"
          type="button"
          class="button"
          @click="
            activeFilter = 'all';
            clearSearch();
          "
        >
          重置筛选
        </button>
        <button
          type="button"
          class="button primary"
          @click="router.push({ name: 'admin-nodes' })"
        >
          <Icon name="settings" :size="15" />前往后台配置
        </button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.home-page {
  max-width: 1320px;
  margin: 0 auto;
  padding: 20px 20px 42px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.home-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.filter-tabs {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 4px;
  border-radius: 12px;
  background: var(--glass-light-control, rgba(232, 242, 238, 0.72));
  border: 1px solid var(--glass-light-border, rgba(255, 255, 255, 0.65));
  backdrop-filter: blur(14px) saturate(145%);
  -webkit-backdrop-filter: blur(14px) saturate(145%);
  overflow-x: auto;
  max-width: 100%;
}

:global(.dark) .filter-tabs {
  background: var(--glass-dark-control, rgba(15, 22, 34, 0.76));
  border-color: var(--glass-dark-border, rgba(255, 255, 255, 0.14));
}

.filter-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 11px;
  border-radius: 8px;
  font-size: 12px;
  font-weight: 500;
  color: var(--glass-light-muted-text);
  white-space: nowrap;
  transition: background-color 0.16s ease, color 0.16s ease;
}

:global(.dark) .filter-tab {
  color: var(--glass-dark-muted-text);
}

.filter-tab:hover {
  color: var(--glass-light-text);
}

:global(.dark) .filter-tab:hover {
  color: var(--glass-dark-text);
}

.filter-tab.active {
  background: rgba(255, 255, 255, 0.9);
  color: #059669;
  font-weight: 600;
  box-shadow: 0 2px 8px -2px rgba(15, 23, 42, 0.12);
}

:global(.dark) .filter-tab.active {
  background: rgba(255, 255, 255, 0.12);
  color: #34d399;
  box-shadow: 0 2px 10px -2px rgba(0, 0, 0, 0.4);
}

.tab-count {
  font-size: 10.5px;
  font-variant-numeric: tabular-nums;
  opacity: 0.75;
}

.toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-left: auto;
}

.density-group {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 4px;
  border-radius: 12px;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(14px);
}

:global(.dark) .density-group {
  background: var(--glass-dark-control);
  border-color: var(--glass-dark-border);
}

.density-btn {
  height: 30px;
  padding: 0 9px;
  border-radius: 8px;
  font-size: 11.5px;
  color: var(--glass-light-muted-text);
  transition: background-color 0.15s ease, color 0.15s ease;
}

:global(.dark) .density-btn {
  color: var(--glass-dark-muted-text);
}

.density-btn.active {
  background: rgba(255, 255, 255, 0.88);
  color: #059669;
  font-weight: 600;
}

:global(.dark) .density-btn.active {
  background: rgba(255, 255, 255, 0.12);
  color: #34d399;
}

.search-wrap {
  width: 38px;
  transition: width 0.2s ease;
}

.search-wrap.expanded {
  width: 240px;
}

.search-trigger {
  width: 38px;
  height: 38px;
  border-radius: 12px;
  display: grid;
  place-items: center;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(14px);
  color: inherit;
}

:global(.dark) .search-trigger {
  background: var(--glass-dark-control);
  border-color: var(--glass-dark-border);
}

.search-input-box {
  position: relative;
  height: 38px;
  display: flex;
  align-items: center;
}

.search-input-box input {
  width: 100%;
  height: 38px;
  padding: 0 30px 0 32px;
  border-radius: 12px;
  font-size: 12.5px;
  background: var(--glass-light-card);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(14px);
}

:global(.dark) .search-input-box input {
  background: var(--glass-dark-card);
  border-color: var(--glass-dark-border);
  color: var(--glass-dark-text);
}

.search-icon {
  position: absolute;
  left: 10px;
  opacity: 0.6;
  pointer-events: none;
}

.search-clear {
  position: absolute;
  right: 8px;
  width: 22px;
  height: 22px;
  border-radius: 6px;
  display: grid;
  place-items: center;
  opacity: 0.65;
}

.search-clear:hover {
  opacity: 1;
}

.cards-grid {
  display: grid;
  grid-template-columns: 1fr;
}

.cards-grid.grid-compact {
  gap: 14px;
}

.cards-grid.grid-comfortable {
  gap: 18px;
}

.cards-grid.grid-large {
  gap: 22px;
}

@media (min-width: 640px) {
  .cards-grid.grid-compact {
    grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
  }
  .cards-grid.grid-comfortable {
    grid-template-columns: repeat(auto-fill, minmax(340px, 1fr));
  }
  .cards-grid.grid-large {
    grid-template-columns: repeat(auto-fill, minmax(400px, 1fr));
  }
}

.empty-glass {
  padding: 48px 24px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}

.empty-ico {
  opacity: 0.45;
}

.empty-glass h2 {
  font-size: 16px;
  font-weight: 600;
}

.empty-glass p {
  font-size: 13px;
  opacity: 0.72;
  max-width: 420px;
}

.empty-actions {
  display: flex;
  gap: 10px;
  margin-top: 8px;
}

.card-fade-enter-active,
.card-fade-leave-active {
  transition: opacity 0.2s ease, transform 0.22s ease;
}

.card-fade-enter-from,
.card-fade-leave-to {
  opacity: 0;
  transform: translateY(8px) scale(0.985);
}

@media (max-width: 640px) {
  .home-page {
    padding: 14px 14px 32px;
  }
  .density-group {
    display: none;
  }
  .search-wrap.expanded {
    width: 190px;
  }
}
</style>
