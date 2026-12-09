<script setup lang="ts">
defineProps<{ name: string; size?: number }>();
const paths: Record<string, string> = {
  pulse: "M3 12h4l3-8 4 16 3-8h4",
  dashboard: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  history: "M3 11a9 9 0 1 1 2 7 M3 4v7h7 M12 7v5l3 2",
  tasks: "M8 4H5v17h14V4h-3 M8 2h8v5H8z M8 12h8 M8 16h5",
  upload: "M12 16V3 M7 8l5-5 5 5 M4 15v5h16v-5",
  chevron: "M9 5l7 7-7 7",
  down: "M5 9l7 7 7-7",
  arrow: "M5 12h14 M13 6l6 6-6 6",
  file: "M14 2H5v20h14V7z M14 2v6h5 M8 13h8 M8 17h5",
  close: "M6 6l12 12 M6 18L18 6",
  check: "M5 12l4 4L19 6",
  refresh: "M20 7a9 9 0 1 0 1 9 M20 2v6h-6",
  search: "M21 21l-5-5 M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0",
  network: "M12 8V3 M5 16v-4h14v4 M9 3h6v5H9z M2 16h6v5H2z M16 16h6v5h-6z",
  clock: "M12 7v5l3 2 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0",
  info: "M12 11v6 M12 7h.01 M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0",
  filter: "M3 5h18l-7 8v6l-4 2v-8z",
};
</script>
<template>
  <svg
    :width="size || 20"
    :height="size || 20"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.65"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <path :d="paths[name] || paths.pulse" />
  </svg>
</template>
