<script setup lang="ts">
import { ChevronRight, House, LogOut } from "@lucide/vue";
import { useWorkspaceStore } from "@/stores/workspace";
import ThemeButton from "./ThemeButton.vue";

defineProps<{ authenticated?: boolean }>();
const emit = defineEmits<{ logout: [] }>();
const store = useWorkspaceStore();
</script>

<template>
  <header class="topbar">
    <div class="breadcrumb">
      <RouterLink to="/" aria-label="返回节点首页"><House :size="16" /> 节点首页</RouterLink>
      <ChevronRight :size="14" />管理后台
    </div>
    <div class="topbar-right">
      <span class="service-status">
        <i class="status-dot" :class="{ offline: !store.health?.analysis_ready }" />
        {{ store.health?.analysis_ready ? "分析引擎在线" : "服务待检查" }}
      </span>
      <ThemeButton />
      <button v-if="authenticated" class="glass-action" aria-label="退出登录" title="退出登录" @click="emit('logout')">
        <LogOut :size="17" />
      </button>
    </div>
  </header>
</template>
