<script setup lang="ts">
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";
const alertVariants = cva("flex flex-wrap items-center gap-2 rounded-2xl border px-4 py-3 text-xs", {
  variants: {
    variant: {
      default: "border-white/65 bg-white/65 text-ink-700",
      warning: "border-amber-300/50 bg-amber-50/80 text-amber-800",
      destructive: "border-red-300/50 bg-red-50/80 text-red-700",
      success: "border-emerald-300/50 bg-emerald-50/80 text-emerald-700",
    },
  },
  defaultVariants: { variant: "default" },
});
defineProps<{ variant?: VariantProps<typeof alertVariants>["variant"]; class?: string; role?: string }>();
</script>
<template>
  <div :class="cn(alertVariants({ variant }), $props.class)" :role="role || 'status'"><slot /></div>
</template>
