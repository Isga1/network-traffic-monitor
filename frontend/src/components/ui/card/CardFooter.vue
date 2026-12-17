<script setup lang="ts">
import { cn } from "@/lib/utils";
defineProps<{ class?: string }>();
</script>
<template><footer :class="cn('flex items-center justify-between gap-3 border-t border-white/50 px-5 py-3', $props.class)"><slot /></footer></template>
