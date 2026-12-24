<script setup lang="ts">
import { computed } from "vue";
import { Moon, Sun } from "@lucide/vue";
import { useTheme } from "@/composables/useTheme";

const theme = useTheme();
const label = computed(() => theme.value === "dark" ? "切换到亮色主题" : "切换到暗夜主题");
</script>

<template>
  <button
    class="glass-action"
    type="button"
    :aria-label="label"
    :title="label"
    @click="theme = theme === 'dark' ? 'light' : 'dark'"
  >
    <Sun v-if="theme === 'dark'" :size="19" />
    <Moon v-else :size="19" />
  </button>
</template>
