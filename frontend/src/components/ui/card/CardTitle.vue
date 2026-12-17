<script setup lang="ts">
import { cn } from "@/lib/utils";
defineProps<{ class?: string }>();
</script>
<template><h2 :class="cn('flex items-center gap-2 text-sm font-semibold text-ink-900', $props.class)"><slot /></h2></template>
