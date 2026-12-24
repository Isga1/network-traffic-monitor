<script setup lang="ts">
import { cn } from "@/lib/utils";
defineProps<{ title?: string; description?: string; class?: string }>();
</script>
<template>
  <div :class="cn('flex flex-col items-center justify-center gap-2 rounded-2xl border border-dashed border-(--line) bg-(--soft) px-6 py-10 text-center', $props.class)">
    <slot name="icon" />
    <p v-if="title" class="text-sm font-medium text-ink-700">{{ title }}</p>
    <p v-if="description" class="max-w-sm text-[11px] text-ink-400">{{ description }}</p>
    <slot />
  </div>
</template>
