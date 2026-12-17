<script setup lang="ts">
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[10px] font-medium",
  {
    variants: {
      variant: {
        default: "border-white/70 bg-white/70 text-ink-700",
        success: "border-emerald-300/60 bg-emerald-50/80 text-emerald-700",
        warning: "border-amber-300/60 bg-amber-50/80 text-amber-700",
        destructive: "border-red-300/60 bg-red-50/80 text-red-700",
      },
    },
    defaultVariants: { variant: "default" },
  },
);
defineProps<{ variant?: VariantProps<typeof badgeVariants>["variant"]; class?: string }>();
</script>

<template>
  <span :class="cn(badgeVariants({ variant }), $props.class)"><slot /></span>
</template>
