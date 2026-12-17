<script setup lang="ts">
import { cn } from "@/lib/utils";
defineProps<{ class?: string }>();
</script>
<template><p :class="cn('mt-1 text-[11px] text-ink-400', $props.class)"><slot /></p></template>
