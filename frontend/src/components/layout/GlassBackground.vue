<script setup lang="ts">
import { useThemeStore } from "@/stores/theme";

const theme = useThemeStore();
</script>

<template>
  <div class="glass-bg-canvas" :class="{ 'no-motion': theme.disableAnimation }" aria-hidden="true">
    <div v-if="theme.lakeBackground" class="glass-bg-lake" />
    <template v-else>
      <div class="glass-bg-base" />
      <div class="glass-bg-orb glass-bg-orb-1" />
      <div class="glass-bg-orb glass-bg-orb-2" />
      <div class="glass-bg-orb glass-bg-orb-3" />
      <div class="glass-bg-grid" />
    </template>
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

.glass-bg-base {
  position: absolute;
  inset: 0;
  background:
    radial-gradient(1100px 680px at 8% -8%, #bdeed9 0%, transparent 60%),
    radial-gradient(960px 640px at 96% 2%, #cbdcf9 0%, transparent 56%),
    radial-gradient(900px 700px at 56% 108%, #f2e5cf 0%, transparent 58%),
    linear-gradient(145deg, #e5f3ee 0%, #ebf1fa 50%, #f1efe9 100%);
  transition: opacity 0.35s ease;
}

.dark .glass-bg-base {
  background:
    radial-gradient(1100px 680px at 10% -6%, rgba(16, 185, 129, 0.22) 0%, transparent 58%),
    radial-gradient(960px 640px at 95% 4%, rgba(56, 189, 248, 0.16) 0%, transparent 54%),
    radial-gradient(920px 680px at 50% 106%, rgba(99, 102, 241, 0.16) 0%, transparent 56%),
    linear-gradient(155deg, #070b14 0%, #0b1220 48%, #091318 100%);
}

.glass-bg-orb {
  position: absolute;
  border-radius: 9999px;
  filter: blur(72px);
  opacity: 0.55;
  will-change: transform;
  animation: orb-drift 22s ease-in-out infinite alternate;
}

.dark .glass-bg-orb {
  opacity: 0.36;
}

.glass-bg-orb-1 {
  width: 480px;
  height: 480px;
  top: -120px;
  left: -80px;
  background: radial-gradient(circle, rgba(22, 163, 122, 0.35), transparent 70%);
}

.glass-bg-orb-2 {
  width: 520px;
  height: 520px;
  top: 12%;
  right: -120px;
  background: radial-gradient(circle, rgba(59, 130, 246, 0.28), transparent 70%);
  animation-delay: -7s;
}

.glass-bg-orb-3 {
  width: 460px;
  height: 460px;
  bottom: -140px;
  left: 38%;
  background: radial-gradient(circle, rgba(16, 185, 129, 0.22), transparent 70%);
  animation-delay: -13s;
}

.glass-bg-grid {
  position: absolute;
  inset: 0;
  opacity: 0.26;
  background-image: radial-gradient(rgba(15, 60, 48, 0.14) 1px, transparent 1px);
  background-size: 28px 28px;
}

.dark .glass-bg-grid {
  opacity: 0.22;
  background-image: radial-gradient(rgba(255, 255, 255, 0.12) 1px, transparent 1px);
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
