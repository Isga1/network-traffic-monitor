<script setup lang="ts">
import { useEventListener } from "@vueuse/core";
import { computed, nextTick, ref } from "vue";
import { describeNode, diskWarning, localImport, panelId, type NodeSnapshot } from "@/composables/useNodeStatus";
import { useThemeStore } from "@/stores/theme";
import type { NodeInfo } from "@/types";
import { number } from "@/utils/format";
import Icon from "@/components/common/AppIcon.vue";
import NodeCard from "@/components/status/NodeCard.vue";

const theme = useThemeStore();
const props = defineProps<{ nodes: NodeInfo[]; registryLoaded: boolean; snapshots: Map<string, NodeSnapshot> }>();

type FilterTab = "all" | "online" | "offline" | "favorite";

const activeFilter = ref<FilterTab>("all");
const searchText = ref("");
const searchExpanded = ref(false);
const searchInputRef = ref<HTMLInputElement | null>(null);

const panel = computed(() => props.nodes.find(node => node.node_id === panelId));
const local = computed(() => props.snapshots.get(panelId));
const localWarning = computed(() => diskWarning(local.value?.storage?.disk));
const allCards = computed(() => props.nodes
  .filter(node => node.node_id !== panelId)
  .map(describeNode));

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

  return [...list].sort((a, b) => {
    const favA = theme.isFavorite(a.id) ? 1 : 0;
    const favB = theme.isFavorite(b.id) ? 1 : 0;
    if (favA !== favB) return favB - favA;
    if (a.online !== b.online) return a.online ? -1 : 1;
    return 0;
  });
});

const gridClass = computed(() => `grid-${theme.cardSize}`);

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
  if (!counts.value.all) return;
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

useEventListener(window, "keydown", handleKeydown);
</script>

<template>
  <div class="home-page">
    <section v-if="panel && theme.showLocalNode" aria-label="本地面板" class="local-tools">
      <RouterLink class="local-title" to="/node/local" aria-label="查看本地面板详情">
        <Icon name="database" :size="18" />本地面板<Icon name="chevron" :size="15" />
      </RouterLink>
      <RouterLink v-if="panel.health?.analysis_ready" class="button small primary" :to="localImport">
        <Icon name="upload" :size="16" />导入抓包文件
      </RouterLink>
      <RouterLink v-else class="button small" :to="{ name: 'tasks' }">导入任务</RouterLink>
      <RouterLink class="text-button" to="/node/local?tab=history">
        历史批次 <span v-if="local?.history?.total != null">{{ number(local.history.total) }}</span>
      </RouterLink>
      <RouterLink class="text-button" to="/node/local?tab=analysis">流量分析</RouterLink>
      <p v-if="local?.historyError" role="alert">本地批次读取失败 · {{ local.historyError }}</p>
      <p v-if="local?.storageError" role="alert">本地存储状态暂不可用 · {{ local.storageError }}</p>
      <p v-if="localWarning" role="alert">本地磁盘{{ localWarning }}</p>
    </section>

    <div v-if="registryLoaded" class="home-toolbar">
      <h1>采集节点</h1>
      <div v-if="counts.all" class="filter-tabs" role="tablist" aria-label="节点筛选">
        <button
          v-for="tab in ([
            { key: 'all', label: '全部', count: counts.all },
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

      <div v-if="counts.all" class="toolbar-right">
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
            :aria-pressed="theme.cardSize === size.key"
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
            <Icon name="search" :size="18" />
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

    <TransitionGroup
      v-if="filteredCards.length"
      :name="theme.disableAnimation ? '' : 'card-fade'"
      tag="section"
      class="cards-grid"
      :class="gridClass"
      aria-label="节点列表"
    >
      <NodeCard
        v-for="card in filteredCards"
        :key="card.id"
        :card="card"
        :snapshot="snapshots.get(card.id)"
      />
    </TransitionGroup>

    <section v-else-if="registryLoaded" class="empty-nodes" role="status">
      <template v-if="searchText || activeFilter !== 'all'">
        没有匹配的节点
        <button type="button" class="button small" @click="activeFilter = 'all'; clearSearch()">重置筛选</button>
      </template>
      <template v-else>
        暂无采集节点
        <RouterLink class="button small" :to="{ name: 'nodes' }">登记节点</RouterLink>
      </template>
    </section>
  </div>
</template>

<style scoped>
.home-page {
  max-width: var(--page-width);
  margin: 0 auto;
  padding: var(--page-padding) var(--page-padding) 50px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.local-tools, .local-title, .home-toolbar, .empty-nodes {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 16px;
}
.local-tools { border-bottom: 1px solid var(--line); padding-bottom: 16px; }
.local-title { gap: 6px; font-size: 16px; font-weight: 650; }
.local-title:hover { color: var(--green); }
.local-tools .text-button { font-size: 14px; min-height: 34px; }
.local-tools .button { font-size: 14px; }
.local-tools p { flex-basis: 100%; color: var(--danger); font-size: 14px; overflow-wrap: anywhere; }
.home-toolbar h1 { font-size: 20px; letter-spacing: normal; }
.empty-nodes { font-size: 14px; color: var(--secondary); }
.filter-tabs, .density-group, .toolbar-right, .search-input-box {
  display: flex;
  align-items: center;
  gap: 3px;
  min-width: 0;
}
.filter-tabs, .density-group, .search-trigger {
  padding: 3px;
  border-radius: 11px;
  background: var(--glass-bg);
  border: 1px solid var(--glass-edge);
}
.filter-tabs { overflow-x: auto; max-width: 100%; }
.filter-tab, .density-btn, .search-trigger {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  height: 32px;
  padding: 0 11px;
  border-radius: 8px;
  font-size: 14px;
  color: var(--secondary);
  white-space: nowrap;
}
.filter-tab:hover, .density-btn:hover, .search-trigger:hover { color: var(--ink); background: var(--hover); }
.filter-tab.active, .density-btn.active { color: var(--green); background: var(--selected); font-weight: 650; }
.filter-tab:focus-visible { outline-offset: -3px; }
.tab-count { font-size: 13px; font-variant-numeric: tabular-nums; }
.toolbar-right { gap: 10px; margin-left: auto; }
.search-trigger { height: 40px; width: 40px; }
.search-wrap.expanded { width: 240px; min-width: 0; }
.search-input-box { position: relative; }
.search-input-box input { width: 100%; height: 40px; padding: 0 32px; font-size: 14px; background: var(--glass-bg); }
.search-icon, .search-clear { position: absolute; color: var(--secondary); }
.search-icon { left: 10px; pointer-events: none; }
.search-clear { right: 3px; display: grid; place-items: center; width: 30px; height: 30px; }
.cards-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(100%, var(--card-width)), 1fr));
  gap: 16px;
}
.grid-compact { --card-width: 300px; gap: 12px; }
.grid-comfortable { --card-width: 360px; }
.grid-large { --card-width: 500px; gap: 20px; }

.card-fade-enter-active,
.card-fade-leave-active {
  transition: opacity 0.2s ease, transform 0.22s ease;
}

.card-fade-enter-from,
.card-fade-leave-to {
  opacity: 0;
  transform: translateY(10px) scale(0.985);
}

@media (max-width: 760px) {
  .density-group { display: none; }
  .home-toolbar h1 { flex-basis: 100%; font-size: 18px; }
  .home-toolbar { gap: 8px; }
  .filter-tabs { flex: 1; gap: 1px; }
  .filter-tab { flex: 1; padding: 0 4px; font-size: 13px; gap: 4px; }
  .tab-count { font-size: 12px; }
  .home-toolbar:has(.expanded) .toolbar-right, .search-wrap.expanded { width: 100%; }
}
@media (max-width: 540px) {
  .local-tools { gap: 4px 14px; padding-bottom: 10px; display: grid; grid-template-columns: 1fr auto; }
  .local-tools .button { font-size: 13px; }
  .local-tools .text-button { justify-self: start; }
  .local-tools p { grid-column: 1 / -1; }
}
</style>
