<script setup lang="ts">
import { cn } from "@/lib/utils";
defineProps<{ class?: string }>();
</script>
<template><span :class="cn('inline-block h-4 w-4 animate-spin rounded-full border-2 border-brand-500/25 border-t-brand-500', $props.class)" role="status" aria-label="???" /></template>
