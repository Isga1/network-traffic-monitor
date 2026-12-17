<script setup lang="ts">
import { cn } from "@/lib/utils";
defineProps<{ class?: string }>();
</script>
<template><div :class="cn('animate-pulse rounded-xl bg-white/55 shadow-inner', $props.class)" /></template>
