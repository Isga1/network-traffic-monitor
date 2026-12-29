<script setup lang="ts">
import { useWindowScroll } from "@vueuse/core";
import { computed } from "vue";
import { useRoute } from "vue-router";
import { panelId } from "@/composables/useNodeStatus";
import { useThemeStore } from "@/stores/theme";
import type { Health } from "@/types";
import Icon from "@/components/common/AppIcon.vue";

defineProps<{ authenticated?: boolean; health?: Health | null; refreshing: boolean; admin?: boolean }>();
const emit = defineEmits<{ logout: []; refresh: [] }>();

const route = useRoute();
const theme = useThemeStore();
const { y } = useWindowScroll();
const themeTitle = computed(() => theme.isDark ? "切换到亮色主题" : "切换到暗夜主题");
const adminQuery = computed(() =>
  route.params.nodeId && route.params.nodeId !== panelId ? { node: route.params.nodeId } : {},
);
</script>

<template>
  <header
    class="glass-header"
    :class="{ scrolled: y > 8 }"
  >
    <div class="glass-header-inner">
      <RouterLink class="header-brand" to="/" aria-label="流量观测台首页">
        <span class="header-brand-mark">
          <Icon name="pulse" :size="24" />
        </span>
        <span class="header-brand-text">
          <strong>流量观测台</strong>
          <small>NETWORK OBSERVATORY</small>
        </span>
      </RouterLink>

      <div class="header-actions">
        <span
          class="header-status-pill"
          :class="{ degraded: !health?.analysis_ready }"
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
          @click="theme.themeMode = theme.isDark ? 'light' : 'dark'"
        >
          <Icon :name="theme.isDark ? 'moon' : 'sun'" :size="19" />
          <span class="btn-label hide-sm">{{ theme.isDark ? '暗夜' : '亮色' }}</span>
        </button>

        <button
          type="button"
          class="header-icon-btn"
          title="刷新节点与状态"
          aria-label="刷新节点状态"
          :disabled="refreshing"
          @click="emit('refresh')"
        >
          <Icon name="refresh" :size="19" :class="{ 'spin-anim': refreshing }" />
        </button>

        <RouterLink v-if="admin" to="/" class="header-pill-btn active" aria-label="返回节点首页">
          <Icon name="home" :size="17" />
          <span>节点首页</span>
        </RouterLink>
        <RouterLink v-else :to="{ name: 'nodes', query: adminQuery }" class="header-pill-btn"
          title="后台配置与管理" aria-label="后台管理">
          <Icon name="settings" :size="17" />
          <span>后台管理</span>
        </RouterLink>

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
  backdrop-filter: blur(19px) saturate(150%);
  -webkit-backdrop-filter: blur(19px) saturate(150%);
  transition: background-color 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease;
}

.dark .glass-header {
  background: var(--glass-dark-header, rgba(11, 16, 28, 0.76));
}

.glass-header.scrolled {
  border-bottom-color: var(--glass-light-border, rgba(255, 255, 255, 0.65));
  box-shadow: 0 10px 29px -19px rgba(15, 23, 42, 0.22);
}

.dark .glass-header.scrolled {
  border-bottom-color: var(--glass-dark-border, rgba(255, 255, 255, 0.14));
  box-shadow: 0 12px 34px -14px rgba(0, 0, 0, 0.55);
}

.glass-header-inner {
  max-width: var(--page-width);
  margin: 0 auto;
  height: 72px;
  padding: 0 var(--page-padding);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
}

.header-brand {
  display: flex;
  align-items: center;
  gap: 13px;
  min-width: 0;
  text-decoration: none;
  color: inherit;
}

.header-brand-mark {
  width: 43px;
  height: 43px;
  border-radius: 13px;
  display: grid;
  place-items: center;
  color: #fff;
  background: linear-gradient(135deg, #10b981, #059669);
  box-shadow: 0 10px 22px -10px rgba(16, 185, 129, 0.7);
  flex-shrink: 0;
}

.header-brand-text {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.header-brand-text strong {
  font-size: 19px;
  font-weight: 700;
  letter-spacing: 0.2px;
  line-height: 1.2;
  white-space: nowrap;
}

.header-brand-text small {
  font-size: 11px;
  letter-spacing: 1.4px;
  opacity: 0.65;
  margin-top: 2px;
}

.header-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-shrink: 0;
}

.header-status-pill {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 38px;
  padding: 0 13px;
  border-radius: 999px;
  font-size: 14px;
  background: rgba(16, 185, 129, 0.12);
  color: #0f766e;
  border: 1px solid rgba(16, 185, 129, 0.22);
}

.dark .header-status-pill {
  color: #6ee7b7;
  background: rgba(16, 185, 129, 0.14);
  border-color: rgba(16, 185, 129, 0.28);
}

.header-status-pill.degraded {
  background: rgba(245, 158, 11, 0.14);
  color: #b45309;
  border-color: rgba(245, 158, 11, 0.28);
}

.dark .header-status-pill.degraded {
  color: #fcd34d;
}

.header-icon-btn,
.header-pill-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  height: 41px;
  padding: 0 13px;
  border-radius: 12px;
  font-size: 14px;
  font-weight: 500;
  background: rgba(255, 255, 255, 0.52);
  border: 1px solid rgba(148, 163, 184, 0.25);
  color: inherit;
  transition: background-color 0.18s ease, border-color 0.18s ease, transform 0.15s ease;
}

.dark .header-icon-btn,
.dark .header-pill-btn {
  background: rgba(255, 255, 255, 0.08);
  border-color: rgba(255, 255, 255, 0.12);
}

.header-icon-btn:hover:not(:disabled),
.header-pill-btn:not(.active):hover {
  background: rgba(255, 255, 255, 0.82);
  border-color: rgba(16, 185, 129, 0.35);
}

.dark .header-icon-btn:hover:not(:disabled),
.dark .header-pill-btn:not(.active):hover {
  background: rgba(255, 255, 255, 0.16);
  border-color: rgba(52, 211, 153, 0.4);
}

.header-pill-btn.active:hover { filter: brightness(0.92); }
.glass-header .header-pill-btn.active {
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

@media (max-width: 720px) {
  .hide-sm, .header-brand-text small { display: none; }
  .glass-header-inner { height: 62px; gap: 6px; }
  .header-brand { gap: 8px; }
  .header-brand-mark { width: 36px; height: 36px; }
  .header-brand-text strong { font-size: 16px; }
  .header-actions { gap: 6px; }
  .header-icon-btn, .header-pill-btn { height: 36px; padding: 0 9px; }
}
@media (max-width: 550px) {
  .header-status-pill { display: none; }
  .header-pill-btn span { display: none; }
}
@media (max-width: 340px) {
  .header-brand-text { display: none; }
}
</style>
