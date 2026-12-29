<script setup lang="ts">
import type { Sort } from "@/composables/useTableQuery";

const props = defineProps<{ columns: { key: string; label: string }[]; sort: Sort | null }>();
const emit = defineEmits<{ sort: [key: string] }>();
</script>
<template>
  <th :aria-sort="props.columns.some((column) => column.key === sort?.sort)
    ? sort?.order === 'asc' ? 'ascending' : 'descending' : 'none'">
    <button v-for="column in columns" :key="column.key" type="button" class="sort-heading"
      @click="emit('sort', column.key)">
      {{ column.label }}<i aria-hidden="true">{{ sort?.sort === column.key ? sort.order === 'asc' ? '↑' : '↓' : '↕' }}</i>
    </button>
  </th>
</template>
<style scoped>
.sort-heading { appearance: none; border: 0; padding: 3px 2px; background: transparent; color: inherit;
  font: inherit; border-radius: .25rem; white-space: nowrap; cursor: pointer; }
.sort-heading i { font-style: normal; margin-left: .25rem; opacity: .7; }
.sort-heading:hover, .sort-heading:focus-visible { color: var(--accent, #187e63); }
</style>
