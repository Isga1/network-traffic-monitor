<script setup lang="ts">
import { cn } from "@/lib/utils";
defineProps<{ class?: string }>();
</script>
<template>
  <section :class="cn('rounded-2xl border border-white/65 bg-white/60 backdrop-blur-xl shadow-[0_18px_45px_-24px_rgba(10,56,43,.42)]', $props.class)">
    <slot />
  </section>
</template>
