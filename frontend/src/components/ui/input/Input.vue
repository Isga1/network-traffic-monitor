<script setup lang="ts">
import { cn } from "@/lib/utils";
const model = defineModel<string | number>({ default: "" });
defineProps<{ class?: string; type?: string; placeholder?: string; ariaLabel?: string; disabled?: boolean }>();
</script>
<template>
  <input
    v-model="model"
    :type="type || 'text'"
    :placeholder="placeholder"
    :aria-label="ariaLabel"
    :disabled="disabled"
    :class="cn('h-10 w-full rounded-xl border border-ink-900/10 bg-white/75 px-3 text-xs text-ink-700 shadow-inner outline-none transition focus:border-brand-400/60 focus:ring-2 focus:ring-brand-400/20 disabled:opacity-50', $props.class)"
  />
</template>
