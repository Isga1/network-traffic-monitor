<script setup lang="ts">
import { cn } from "@/lib/utils";
defineProps<{ class?: string }>();
</script>
<template><header :class="cn('flex items-start justify-between gap-3 px-5 pt-5 pb-3', $props.class)"><slot /></header></template>
