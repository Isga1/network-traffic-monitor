<script setup lang="ts">
import { onMounted, ref, useId } from "vue";
import { PopoverContent, PopoverPortal, PopoverRoot, PopoverTrigger } from "reka-ui";
import Icon from "./AppIcon.vue";

defineProps<{ label: string }>();
const open = ref(false);
const description = useId();
const anchor = ref<HTMLElement>();
const portal = ref<HTMLElement>();

// Native dialogs make the rest of the document inert, including body-level portals.
onMounted(() => {
  portal.value = anchor.value?.closest<HTMLElement>("dialog, [aria-modal=true]") ?? undefined;
});

// Keep focus on the trigger so Tab continues through the form in document order.
function dismiss(event: KeyboardEvent) {
  if (!open.value) return;
  event.preventDefault();
  event.stopPropagation();
  open.value = false;
}
</script>

<template>
  <PopoverRoot v-model:open="open">
    <PopoverTrigger as-child :aria-label="label" :aria-describedby="open ? description : undefined"
      @keydown.esc="dismiss">
      <button ref="anchor" type="button" class="info-trigger">
        <Icon name="info" :size="16" />
      </button>
    </PopoverTrigger>
    <PopoverPortal :to="portal">
      <PopoverContent as-child :side-offset="6" :collision-boundary="portal" :collision-padding="12" @open-auto-focus.prevent>
        <div class="info-content"><span :id="description"><slot /></span></div>
      </PopoverContent>
    </PopoverPortal>
  </PopoverRoot>
</template>

<style scoped>
.info-trigger {
  display: inline-grid;
  place-items: center;
  flex: none;
  vertical-align: middle;
  width: 26px;
  height: 26px;
  border-radius: 50%;
  color: var(--secondary);
}
.info-trigger:hover, .info-trigger[aria-expanded="true"] { color: var(--green); background: var(--selected); }
.info-trigger:focus-visible { outline: 2px solid var(--green); outline-offset: 1px; }
.info-content {
  z-index: 200;
  width: max-content;
  max-width: min(320px, var(--reka-popover-content-available-width));
  max-height: var(--reka-popover-content-available-height);
  overflow: auto;
  overflow-wrap: anywhere;
  padding: 10px 13px;
  background: var(--solid);
  color: var(--ink);
  border: 1px solid var(--line);
  border-radius: 10px;
  box-shadow: var(--glass-shadow);
  font-size: 13px;
  line-height: 1.65;
}
</style>
