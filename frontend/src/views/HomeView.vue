<script setup lang="ts">
import { useEventListener } from "@vueuse/core";
import { computed, nextTick, ref } from "vue";
import { useRouter } from "vue-router";
import { describeNode, panelId, type NodeSnapshot } from "@/composables/useNodeStatus";
import { useThemeStore } from "@/stores/theme";
import type { NodeInfo } from "@/types";
import Icon from "@/components/common/AppIcon.vue";
import NodeCard from "@/components/status/NodeCard.vue";

const router = useRouter();
const theme = useThemeStore();
const props = defineProps<{ nodes: NodeInfo[]; snapshots: Map<string, NodeSnapshot> }>();

type FilterTab = "all" | "online" | "offline" | "favorite";

const activeFilter = ref<FilterTab>("all");
const searchText = ref("");
const searchExpanded = ref(false);
const searchInputRef = ref<HTMLInputElement | null>(null);

const allCards = computed(() => props.nodes
  .filter(node => theme.showLocalNode || node.node_id !== panelId)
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
    <h1 class="visually-hidden">节点状态</h1>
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
          @click="router.push({ name: 'nodes' })"
        >
          <Icon name="settings" :size="15" />前往后台配置
        </button>
      </div>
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
  gap: 24px;
}

.home-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.filter-tabs {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px;
  border-radius: 14px;
  background: var(--glass-light-control, rgba(232, 242, 238, 0.72));
  border: 1px solid var(--glass-light-border, rgba(255, 255, 255, 0.65));
  backdrop-filter: blur(17px) saturate(145%);
  -webkit-backdrop-filter: blur(17px) saturate(145%);
  overflow-x: auto;
  max-width: 100%;
}

.dark .filter-tabs {
  background: var(--glass-dark-control, rgba(15, 22, 34, 0.76));
  border-color: var(--glass-dark-border, rgba(255, 255, 255, 0.14));
}

.filter-tab {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 38px;
  padding: 0 15px;
  border-radius: 10px;
  font-size: 14px;
  font-weight: 500;
  color: var(--glass-light-muted-text);
  white-space: nowrap;
  transition: background-color 0.16s ease, color 0.16s ease;
}

.dark .filter-tab {
  color: var(--glass-dark-muted-text);
}

.filter-tab:hover {
  color: var(--glass-light-text);
}

.dark .filter-tab:hover {
  color: var(--glass-dark-text);
}

.filter-tab.active {
  background: rgba(255, 255, 255, 0.9);
  color: #059669;
  font-weight: 600;
  box-shadow: 0 2px 10px -2px rgba(15, 23, 42, 0.12);
}

.dark .filter-tab.active {
  background: rgba(255, 255, 255, 0.12);
  color: #34d399;
  box-shadow: 0 2px 12px -2px rgba(0, 0, 0, 0.4);
}

.tab-count {
  font-size: 13px;
  font-variant-numeric: tabular-nums;
  opacity: 0.75;
}

.toolbar-right {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-left: auto;
}

.density-group {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 5px;
  border-radius: 14px;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(17px);
}

.dark .density-group {
  background: var(--glass-dark-control);
  border-color: var(--glass-dark-border);
}

.density-btn {
  height: 38px;
  padding: 0 11px;
  border-radius: 10px;
  font-size: 14px;
  color: var(--glass-light-muted-text);
  transition: background-color 0.15s ease, color 0.15s ease;
}

.dark .density-btn {
  color: var(--glass-dark-muted-text);
}

.density-btn.active {
  background: rgba(255, 255, 255, 0.88);
  color: #059669;
  font-weight: 600;
}

.dark .density-btn.active {
  background: rgba(255, 255, 255, 0.12);
  color: #34d399;
}

.search-wrap {
  width: 46px;
  transition: width 0.2s ease;
}

.search-wrap.expanded {
  width: 240px;
}

.search-trigger {
  width: 46px;
  height: 46px;
  border-radius: 14px;
  display: grid;
  place-items: center;
  background: var(--glass-light-control);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(17px);
  color: inherit;
}

.dark .search-trigger {
  background: var(--glass-dark-control);
  border-color: var(--glass-dark-border);
}

.search-input-box {
  position: relative;
  height: 46px;
  display: flex;
  align-items: center;
}

.search-input-box input {
  width: 100%;
  height: 46px;
  padding: 0 36px 0 38px;
  border-radius: 14px;
  font-size: 15px;
  background: var(--glass-light-card);
  border: 1px solid var(--glass-light-border);
  backdrop-filter: blur(17px);
}

.dark .search-input-box input {
  background: var(--glass-dark-card);
  border-color: var(--glass-dark-border);
  color: var(--glass-dark-text);
}

.search-icon {
  position: absolute;
  left: 12px;
  z-index: 1;
  opacity: 0.6;
  pointer-events: none;
}

.search-clear {
  position: absolute;
  right: 10px;
  width: 26px;
  height: 26px;
  border-radius: 7px;
  display: grid;
  place-items: center;
  opacity: 0.65;
}

.search-clear:hover {
  opacity: 1;
}

.cards-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
}

.cards-grid.grid-compact {
  gap: 17px;
}

.cards-grid.grid-comfortable {
  gap: 22px;
}

.cards-grid.grid-large {
  gap: 26px;
}

@media (min-width: 640px) {
  .cards-grid.grid-compact {
    grid-template-columns: repeat(auto-fill, minmax(336px, 1fr));
  }
  .cards-grid.grid-comfortable {
    grid-template-columns: repeat(auto-fill, minmax(432px, 1fr));
  }
  .cards-grid.grid-large {
    grid-template-columns: repeat(auto-fill, minmax(650px, 1fr));
  }
}

.empty-glass {
  padding: 58px 29px;
  text-align: center;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 12px;
}

.empty-ico {
  opacity: 0.45;
}

.empty-glass h2 {
  font-size: 19px;
  font-weight: 600;
}

.empty-glass p {
  font-size: 16px;
  opacity: 0.72;
  max-width: 420px;
}

.empty-actions {
  display: flex;
  gap: 12px;
  margin-top: 10px;
}

.card-fade-enter-active,
.card-fade-leave-active {
  transition: opacity 0.2s ease, transform 0.22s ease;
}

.card-fade-enter-from,
.card-fade-leave-to {
  opacity: 0;
  transform: translateY(10px) scale(0.985);
}

@media (max-width: 640px) {
  .home-page { gap: 15px; }
  .density-group { display: none; }
  .home-toolbar { gap: 6px; }
  .filter-tabs { flex: 1; gap: 1px; justify-content: space-between; padding: 3px; }
  .filter-tab { flex: 1; justify-content: center; font-size: 13px; padding: 0 4px; gap: 4px; }
  .tab-count { font-size: 11px; }
  .home-toolbar:has(.expanded) .toolbar-right, .search-wrap.expanded { width: 100%; }
  .empty-actions { flex-wrap: wrap; justify-content: center; }
}
@media (max-width: 360px) {
  .filter-tab { font-size: 12px; }
  .tab-count { display: none; }
}
</style>
