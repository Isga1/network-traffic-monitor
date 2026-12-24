<script setup lang="ts">
import { computed } from "vue";
import Icon from "@/components/common/AppIcon.vue";
import { useWorkspaceStore } from "@/stores/workspace";

const workspace = useWorkspaceStore();
const navItems = computed(() => [
  { name: "nodes", label: "节点管理", icon: "network" },
  { name: "rules", label: "告警规则", icon: "filter" },
  { name: "storage", label: "存储策略", icon: "database" },
  {
    name: "tasks",
    label: "离线导入",
    icon: "upload",
    dot: workspace.pending,
  },
  {
    name: "history",
    label: "批次管理",
    icon: "history",
    count: workspace.history.total,
  },
  { name: "appearance", label: "主题与外观", icon: "palette" },
] as const);

</script>

<template>
  <div class="admin-shell">
    <aside class="admin-rail panel" aria-label="后台配置导航">
      <div class="rail-head">
        <span class="rail-eyebrow">ADMIN WORKSPACE</span>
        <strong>后台配置中心</strong>
      </div>

      <nav class="rail-nav">
        <button
          v-for="item in navItems"
          :key="item.name"
          type="button"
          class="rail-link"
          :class="{ active: workspace.view === item.name }"
          :aria-current="workspace.view === item.name ? 'page' : undefined"
          :aria-label="item.label"
          @click="workspace.navigate(item.name)"
        >
          <Icon :name="item.icon" :size="19" />
          <span>{{ item.label }}</span>
          <span v-if="'count' in item" class="rail-count">{{ item.count }}</span>
          <span v-if="'dot' in item && item.dot" class="status-dot" />
        </button>
      </nav>

      <div class="rail-foot">
        <RouterLink class="rail-back-btn" to="/">
          <Icon name="arrow-left" :size="15" />
          <span>返回节点卡片首页</span>
        </RouterLink>
      </div>
    </aside>

    <section class="admin-content">
      <slot />
    </section>
  </div>
</template>

<style scoped>
.admin-shell {
  max-width: var(--page-width);
  margin: 0 auto;
  padding: var(--page-padding) var(--page-padding) 52px;
  display: grid;
  grid-template-columns: minmax(224px, 22.5%) minmax(0, 1fr);
  gap: 24px;
  align-items: start;
}

.admin-rail {
  position: sticky;
  top: 94px;
  padding: 19px 14px;
  display: flex;
  flex-direction: column;
  gap: 17px;
}

.rail-head {
  padding: 5px 10px 10px;
  display: flex;
  flex-direction: column;
  gap: 5px;
  border-bottom: 1px solid rgba(148, 163, 184, 0.2);
}

.rail-eyebrow {
  font-size: 11px;
  letter-spacing: 1.3px;
  opacity: 0.65;
}

.rail-head strong {
  font-size: 17px;
  font-weight: 700;
}

.rail-nav {
  display: flex;
  flex-direction: column;
  gap: 5px;
}

.rail-link {
  display: flex;
  align-items: center;
  gap: 12px;
  height: 48px;
  padding: 0 14px;
  border-radius: 12px;
  font-size: 16px;
  font-weight: 500;
  color: var(--glass-light-muted-text);
  transition: background-color 0.16s ease, color 0.16s ease;
  text-align: left;
}

.dark .rail-link {
  color: var(--glass-dark-muted-text);
}

.rail-link:hover {
  background: rgba(148, 163, 184, 0.14);
}

.rail-link.active {
  background: linear-gradient(135deg, rgba(16, 185, 129, 0.22), rgba(16, 185, 129, 0.1));
  color: #047857;
  font-weight: 600;
}

.dark .rail-link.active {
  background: linear-gradient(135deg, rgba(16, 185, 129, 0.26), rgba(16, 185, 129, 0.12));
  color: #34d399;
}

.rail-count {
  margin-left: auto;
  font-size: 13px;
  padding: 1px 8px;
  border-radius: 999px;
  background: rgba(148, 163, 184, 0.18);
  font-variant-numeric: tabular-nums;
}

.rail-foot {
  padding-top: 12px;
  border-top: 1px solid rgba(148, 163, 184, 0.2);
}

.rail-back-btn {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  height: 43px;
  border-radius: 12px;
  font-size: 15px;
  font-weight: 500;
  background: rgba(148, 163, 184, 0.12);
  transition: background-color 0.15s ease;
}

.rail-back-btn:hover {
  background: rgba(16, 185, 129, 0.15);
}

.admin-content { min-width: 0; }

@media (max-width: 1024px) {
  .admin-shell {
    grid-template-columns: 1fr;
    padding: 17px 17px 38px;
  }
  .admin-rail {
    position: static;
    padding: 12px;
  }
  .rail-head,
  .rail-foot {
    display: none;
  }
  .rail-nav {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
  }
  .rail-link {
    height: 38px;
    justify-content: center;
    gap: 6px;
    padding: 0 4px;
    font-size: 13px;
    white-space: nowrap;
  }
  .rail-count { display: none; }
}
@media (max-width: 720px) {
  .rail-nav { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .admin-rail { padding: 8px; }
  .admin-shell { padding: 14px; gap: 16px; }
  .rail-link { font-size: 12px; gap: 4px; }
  .rail-link svg { width: 15px; }
}
@media (max-width: 360px) {
  .rail-link svg { display: none; }
}
</style>
