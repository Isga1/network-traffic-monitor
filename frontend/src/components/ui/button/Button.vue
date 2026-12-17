<script setup lang="ts">
import { cn } from "@/lib/utils";
import { buttonVariants, type ButtonVariants } from "./index";

const props = withDefaults(
  defineProps<{
    variant?: ButtonVariants["variant"];
    size?: ButtonVariants["size"];
    type?: "button" | "submit" | "reset";
    disabled?: boolean;
    class?: string;
  }>(),
  { type: "button", variant: "default", size: "default" },
);
const emit = defineEmits<{ click: [event: MouseEvent] }>();
</script>

<template>
  <button
    :type="props.type"
    :disabled="props.disabled"
    :class="cn(buttonVariants({ variant: props.variant, size: props.size }), props.class)"
    @click="emit('click', $event)"
  >
    <slot />
  </button>
</template>
