<script setup lang="ts">
import { useThemeStore } from "@/stores/theme";

const theme = useThemeStore();
</script>

<template>
  <div class="glass-bg-canvas" :class="{ 'no-motion': theme.disableAnimation }" aria-hidden="true">
    <div v-if="theme.lakeBackground" class="glass-bg-lake" />
    <div v-else class="glass-bg-orb" />
  </div>
</template>

<style scoped>
.glass-bg-canvas {
  position: fixed;
  inset: 0;
  z-index: -1;
  overflow: hidden;
  pointer-events: none;
}

.glass-bg-lake {
  height: 100%;
  background: url("@/assets/lake-day.webp") 65% center / cover;
}

.dark .glass-bg-lake {
  background-image: url("@/assets/lake-night.webp");
}

.glass-bg-orb {
  position: absolute;
  inset: -10%;
  background: radial-gradient(ellipse at 12% 0%, var(--selected), transparent 60%);
  animation: orb-drift 22s ease-in-out infinite alternate;
}

.no-motion .glass-bg-orb {
  animation: none;
}

@keyframes orb-drift {
  0% {
    transform: translate3d(0, 0, 0) scale(1);
  }
  100% {
    transform: translate3d(32px, 24px, 0) scale(1.08);
  }
}

@media (prefers-reduced-motion: reduce) {
  .glass-bg-orb {
    animation: none;
  }
}
</style>
