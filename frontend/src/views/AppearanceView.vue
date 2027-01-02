<script setup lang="ts">
import InfoHint from "@/components/common/InfoHint.vue";
import Icon from "@/components/common/AppIcon.vue";
import { useThemeStore } from "@/stores/theme";
import { GLASS_PRESET_LABELS, type GlassColorPreset, type NodeCardSize, type ThemeMode } from "@/utils/glassTheme";

const theme = useThemeStore();

const themeModes: { value: ThemeMode; label: string; icon: string }[] = [
  { value: "auto", label: "跟随系统", icon: "sun-moon" },
  { value: "light", label: "亮色玻璃", icon: "sun" },
  { value: "dark", label: "暗夜玻璃", icon: "moon" },
];

const presets: { value: GlassColorPreset; label: string; previewBg: string }[] = [
  { value: "emerald", label: GLASS_PRESET_LABELS.emerald, previewBg: "linear-gradient(135deg, #d1fae5, #0f172a)" },
  { value: "soft", label: GLASS_PRESET_LABELS.soft, previewBg: "linear-gradient(135deg, #f8fafc, #1e293b)" },
  { value: "contrast", label: GLASS_PRESET_LABELS.contrast, previewBg: "linear-gradient(135deg, #ffffff, #020617)" },
  { value: "midnight", label: GLASS_PRESET_LABELS.midnight, previewBg: "linear-gradient(135deg, #dbeafe, #07111f)" },
];

const cardSizes: { value: NodeCardSize; label: string }[] = [
  { value: "compact", label: "紧凑" },
  { value: "comfortable", label: "适中 (默认)" },
  { value: "large", label: "宽松" },
];
</script>

<template>
  <section class="panel appearance-panel">
    <div class="panel-header">
      <h2>主题模式<InfoHint label="外观设置说明">偏好仅保存在当前浏览器中。</InfoHint></h2>
    </div>
    <div class="option-grid three">
      <button
        v-for="mode in themeModes"
        :key="mode.value"
        type="button"
        class="option-card"
        :class="{ active: theme.themeMode === mode.value }"
        :aria-pressed="theme.themeMode === mode.value"
        @click="theme.themeMode = mode.value"
      >
        <Icon :name="mode.icon" :size="20" />
        <strong>{{ mode.label }}</strong>
      </button>
    </div>
    <div class="panel-header">
      <h2>配色预设</h2>
    </div>
    <div class="option-grid four">
      <button
        v-for="preset in presets"
        :key="preset.value"
        type="button"
        class="option-card"
        :class="{ active: theme.glassPreset === preset.value }"
        :aria-pressed="theme.glassPreset === preset.value"
        @click="theme.glassPreset = preset.value"
      >
        <span class="swatch" :style="{ background: preset.previewBg }" />
        <strong>{{ preset.label }}</strong>
      </button>
    </div>
    <div class="panel-header">
      <h2>节点卡片尺寸</h2>
    </div>
    <div class="option-grid three">
      <button
        v-for="size in cardSizes"
        :key="size.value"
        type="button"
        class="option-card"
        :class="{ active: theme.cardSize === size.value }"
        :aria-pressed="theme.cardSize === size.value"
        @click="theme.cardSize = size.value"
      >
        <strong>{{ size.label }}</strong>
      </button>
    </div>

    <div class="toggle-list">
      <label class="toggle-row">
        首页显示本地面板入口
        <input v-model="theme.showLocalNode" type="checkbox" />
      </label>

      <label class="toggle-row">
        使用湖景背景
        <input v-model="theme.lakeBackground" type="checkbox" />
      </label>

      <label class="toggle-row">
        减少动态效果
        <input v-model="theme.disableAnimation" type="checkbox" />
      </label>
    </div>
  </section>
</template>

<style scoped>
.appearance-panel {
  padding-bottom: 22px;
}

.option-grid {
  display: grid;
  gap: 12px;
  padding: 0 22px;
}

.option-grid.three {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.option-grid.four {
  grid-template-columns: repeat(4, minmax(0, 1fr));
}

.option-card {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 10px 12px;
  border-radius: 12px;
  text-align: left;
  background: rgba(148, 163, 184, 0.1);
  border: 1.5px solid transparent;
  transition: border-color 0.16s ease, background-color 0.16s ease;
}

.dark .option-card {
  background: rgba(255, 255, 255, 0.05);
}

.option-card:hover {
  background: rgba(16, 185, 129, 0.08);
}

.option-card.active {
  border-color: #10b981;
  background: rgba(16, 185, 129, 0.14);
}

.option-card strong {
  font-size: 13.5px;
  font-weight: 600;
}

.swatch {
  width: 32px;
  height: 20px;
  border-radius: 6px;
  border: 1px solid rgba(148, 163, 184, 0.35);
}

.toggle-list {
  margin: 18px 22px 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 10px 0;
  border-top: 1px solid var(--line);
  cursor: pointer;
  font-size: 14px;
}

.toggle-row input {
  width: 18px;
  height: 18px;
  accent-color: #10b981;
}

@media (max-width: 760px) {
  .option-grid.three, .option-grid.four { grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 6px; padding: 0 14px; }
  .option-card { padding: 8px; }
}
</style>
