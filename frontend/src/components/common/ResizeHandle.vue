<script setup lang="ts">
import Icon from "./AppIcon.vue";
const props = defineProps<{
  axis: "x" | "y";
  value: number;
  min: number;
  max: number;
  label: string;
  percent?: boolean;
}>();
const emit = defineEmits<{ change: [value: number] }>();
let start: {
  id: number;
  position: number;
  value: number;
  scale: number;
} | null = null;
function set(value: number) {
  emit("change", Math.max(props.min, Math.min(props.max, Math.round(value))));
}
function down(event: PointerEvent) {
  if (event.button !== 0) return;
  const target = event.currentTarget as HTMLElement;
  target.setPointerCapture(event.pointerId);
  target.focus();
  start = {
    id: event.pointerId,
    position: props.axis === "x" ? event.clientX : event.clientY,
    value: props.value,
    scale: props.percent
      ? 100 / Math.max(1, target.parentElement!.clientWidth)
      : 1,
  };
  event.preventDefault();
}
function move(event: PointerEvent) {
  if (start && event.pointerId === start.id)
    set(
      start.value +
        ((props.axis === "x" ? event.clientX : event.clientY) -
          start.position) *
          start.scale,
    );
}
function key(event: KeyboardEvent) {
  const positive = props.axis === "x" ? "ArrowRight" : "ArrowDown",
    negative = props.axis === "x" ? "ArrowLeft" : "ArrowUp";
  if (event.key === positive || event.key === negative) {
    set(
      props.value +
        (event.key === positive ? 1 : -1) *
          (props.percent ? 1 : event.shiftKey ? 50 : 10),
    );
    event.preventDefault();
  }
  if (event.key === "Home") {
    set(props.min);
    event.preventDefault();
  }
  if (event.key === "End") {
    set(props.max);
    event.preventDefault();
  }
}
</script>
<template>
  <div
    role="separator"
    tabindex="0"
    :aria-label="label"
    :aria-orientation="axis === 'x' ? 'vertical' : 'horizontal'"
    :aria-valuenow="value"
    :aria-valuemin="min"
    :aria-valuemax="max"
    :aria-valuetext="value + (percent ? '%' : ' 像素')"
    class="resize-handle"
    :class="'resize-' + axis"
    @pointerdown="down"
    @pointermove="move"
    @pointerup="start = null"
    @lostpointercapture="start = null"
    @keydown="key"
  >
    <Icon name="grip" :size="14" />
  </div>
</template>
