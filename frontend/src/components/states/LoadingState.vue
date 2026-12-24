<script setup lang="ts">
import Skeleton from "@/components/ui/skeleton/Skeleton.vue";
withDefaults(defineProps<{ label?: string; rows?: number; compact?: boolean }>(), { label: "正在加载…", rows: 3 });
</script>
<template>
  <div class="panel state-panel initial-loading" role="status" aria-live="polite">
    <div class="state-loading-head">
      <span class="spinner" />
      <span>{{ label }}</span>
    </div>
    <div v-if="!compact" class="state-skeleton-grid" aria-hidden="true">
      <Skeleton v-for="index in rows" :key="index" class="state-skeleton" />
    </div>
  </div>
</template>
<style scoped>
.state-panel { padding: 24px; display: grid; gap: 18px; }
.state-loading-head { display: flex; align-items: center; gap: 10px; font-size: 12px; color: var(--secondary); }
.state-skeleton-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
.state-skeleton { height: 74px; }
</style>
