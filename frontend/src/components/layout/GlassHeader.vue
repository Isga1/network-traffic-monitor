<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { storeToRefs } from "pinia";
import Icon from "@/components/common/AppIcon.vue";
import { useThemeStore } from "@/stores/theme";
import { useWorkspaceStore } from "@/stores/workspace";

defineProps<{ authenticated?: boolean }>();
const emit = defineEmits<{ logout: [] }>();

const router = useRouter();
const route = useRoute();
const theme = useThemeStore();
const workspace = useWorkspaceStore();
const { health } = storeToRefs(workspace);

const isScrolled = ref(false);
const refreshing = ref(false);

function onScroll() {
  isScrolled.value = window.scrollY > 8;
}

onMounted(() => {
  onScroll();
  window.addEventListener("scroll", onScroll, { passive: true });
});

onUnmounted(() => {
  window.removeEventListener("scroll", onScroll);
});

const isAdminRoute = computed(() => route.path.startsWith("/admin"));

const themeTitle = computed(() => {
  if (theme.themeMode === "auto") {
    return `主题：跟随系统（当前${theme.isDark ? "暗夜" : "亮色"}）`;
  }
  return theme.themeMode === "dark" ? "主题：暗夜模式" : "主题：亮色模式";
});

const themeIcon = computed(() => {
  if (theme.themeMode === "auto") return "sun-moon";
  return theme.isDark ? "moon" : "sun";
});

async function handleRefresh() {
  if (refreshing.value) return;
  refreshing.value = true;
  try {
    await Promise.allSettled([workspace.loadNodes(true), workspace.refresh()]);
  } finally {
    refreshing.value = false;
  }
}
</script>

<template>
  <header
    class="glass-header"
    :class="{ scrolled: isScrolled }"
  >
    <div class="glass-header-inner">
      <a class="header-brand" href="/" @click.prevent="router.push({ name: 'home' })">
        <span class="header-brand-mark">
          <Icon name="pulse" :size="20" />
        </span>
        <span class="header-brand-text">
          <strong>流量观测台</strong>
          <small>NETWORK OBSERVATORY</small>
        </span>
      </a>

      <div class="header-actions">
        <span
          class="header-status-pill"
          :class="{ degraded: health && !health.analysis_ready }"
          :title="health?.analysis_ready ? '本地解析引擎在线' : (health?.tshark?.message || '检查运行环境')"
        >
          <i class="status-dot" :class="{ offline: !health?.analysis_ready }" />
          <span class="hide-xs">{{ health?.analysis_ready ? "引擎在线" : "服务待检" }}</span>
        </span>

        <button
          type="button"
          class="header-icon-btn"
          :title="themeTitle"
          :aria-label="themeTitle"
          @click="theme.cycleThemeMode()"
        >
          <Icon :name="themeIcon" :size="17" />
          <span class="btn-label hide-sm">{{
            theme.themeMode === "auto" ? "自动" : theme.themeMode === "dark" ? "暗夜" : "亮色"
          }}</span>
        </button>

        <button
          type="button"
          class="header-icon-btn"
          title="刷新节点与状态"
          aria-label="刷新节点与状态"
          :disabled="refreshing"
          @click="handleRefresh"
        >
          <Icon name="refresh" :size="17" :class="{ 'spin-anim': refreshing }" />
        </button>

        <button
          v-if="isAdminRoute"
          type="button"
          class="header-pill-btn active"
          aria-label="返回节点首页"
          @click="router.push({ name: 'home' })"
        >
          <Icon name="home" :size="15" />
          <span>节点首页</span>
        </button>
        <button
          v-else
          type="button"
          class="header-pill-btn"
          title="后台配置与管理"
          aria-label="后台管理"
          @click="router.push({ name: 'admin-nodes' })"
        >
          <Icon name="settings" :size="15" />
          <span>后台管理</span>
        </button>

        <button
          v-if="authenticated"
          type="button"
          class="header-icon-btn"
          title="退出登录"
          aria-label="退出登录"
          @click="emit('logout')"
        >
          <Icon name="logout" :size="16" />
        </button>
      </div>
    </div>
  </header>
</template>

<style scoped>
.glass-header {
  position: sticky;
  top: 0;
  z-index: 30;
  border-bottom: 1px solid transparent;
  background: var(--glass-light-header, rgba(241, 247, 245, 0.72));
  backdrop-filter: blur(16px) saturate(150%);
  -webkit-backdrop-filter: blur(16px) saturate(150%);
  transition: background-color 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
}

:global(.dark) .glass-header {
  background: var(--glass-dark-header, rgba(11, 16, 28, 0.76));
}

.glass-header.scrolled {
  border-bottom-color: var(--glass-light-border, rgba(255, 255, 255, 0.65));
  box-shadow: 0 8px 24px -16px rgba(15, 23, 42, 0.22);
}

:global(.dark) .glass-header.scrolled {
  border-bottom-color: var(--glass-dark-border, rgba(255, 255, 255, 0.14));
  box-shadow: 0 10px 28px -12px rgba(0, 0, 0, 0.55);
}

.glass-header-inner {
  max-width: 1320px;
  margin: 0 auto;
  height: 60px;
  padding: 0 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.header-brand {
  display: flex;
  align-items: center;
  gap: 11px;
  min-width: 0;
  text-decoration: none;
  color: inherit;
}

.header-brand-mark {
  width: 36px;
  height: 36px;
  border-radius: 11px;
  display: grid;
  place-items: center;
  color: #fff;
  background: linear-gradient(135deg, #10b981, #059669);
  box-shadow: 0 8px 18px -8px rgba(16, 185, 129, 0.7);
  flex-shrink: 0;
}

.header-brand-text {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.header-brand-text strong {
  font-size: 16px;
  font-weight: 700;
  letter-spacing: 0.2px;
  line-height: 1.2;
  white-space: nowrap;
}

.header-brand-text small {
  font-size: 9px;
  letter-spacing: 1.4px;
  opacity: 0.65;
  margin-top: 2px;
}

.header-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-shrink: 0;
}

.header-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 11px;
  border-radius: 999px;
  font-size: 12px;
  background: rgba(16, 185, 129, 0.12);
  color: #0f766e;
  border: 1px solid rgba(16, 185, 129, 0.22);
}

:global(.dark) .header-status-pill {
  color: #6ee7b7;
  background: rgba(16, 185, 129, 0.14);
  border-color: rgba(16, 185, 129, 0.28);
}

.header-status-pill.degraded {
  background: rgba(245, 158, 11, 0.14);
  color: #b45309;
  border-color: rgba(245, 158, 11, 0.28);
}

:global(.dark) .header-status-pill.degraded {
  color: #fcd34d;
}

.header-icon-btn,
.header-pill-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  height: 34px;
  padding: 0 11px;
  border-radius: 10px;
  font-size: 12px;
  font-weight: 500;
  background: rgba(255, 255, 255, 0.52);
  border: 1px solid rgba(148, 163, 184, 0.25);
  color: inherit;
  transition: background-color 0.18s ease, border-color 0.18s ease, transform 0.15s ease;
}

:global(.dark) .header-icon-btn,
:global(.dark) .header-pill-btn {
  background: rgba(255, 255, 255, 0.08);
  border-color: rgba(255, 255, 255, 0.12);
}

.header-icon-btn:hover:not(:disabled),
.header-pill-btn:hover:not(:disabled) {
  background: rgba(255, 255, 255, 0.82);
  border-color: rgba(16, 185, 129, 0.35);
}

:global(.dark) .header-icon-btn:hover:not(:disabled),
:global(.dark) .header-pill-btn:hover:not(:disabled) {
  background: rgba(255, 255, 255, 0.16);
  border-color: rgba(52, 211, 153, 0.4);
}

.header-pill-btn.active {
  background: linear-gradient(135deg, #10b981, #059669);
  color: #fff;
  border-color: transparent;
}

.spin-anim {
  animation: spin 0.9s linear infinite;
}

@keyframes spin {
  to {
    transform: rotate(360deg);
  }
}

@media (max-width: 640px) {
  .glass-header-inner {
    padding: 0 14px;
  }
  .hide-sm {
    display: none;
  }
}

@media (max-width: 440px) {
  .hide-xs {
    display: none;
  }
}
</style>
