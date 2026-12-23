<script setup lang="ts">
import Icon from "@/components/common/AppIcon.vue";
import { useThemeStore } from "@/stores/theme";
import { GLASS_PRESET_LABELS, type GlassColorPreset, type NodeCardSize, type ThemeMode } from "@/utils/glassTheme";

const theme = useThemeStore();

const themeModes: { value: ThemeMode; label: string; desc: string; icon: string }[] = [
  { value: "auto", label: "跟随系统", desc: "自动匹配操作系统亮色/暗夜偏好", icon: "sun-moon" },
  { value: "light", label: "亮色玻璃", desc: "清透日光背景与柔和磨砂质感", icon: "sun" },
  { value: "dark", label: "暗夜玻璃", desc: "深邃午夜背景与高对比度夜视", icon: "moon" },
];

const presets: { value: GlassColorPreset; label: string; previewBg: string }[] = [
  { value: "emerald", label: GLASS_PRESET_LABELS.emerald, previewBg: "linear-gradient(135deg, #d1fae5, #0f172a)" },
  { value: "soft", label: GLASS_PRESET_LABELS.soft, previewBg: "linear-gradient(135deg, #f8fafc, #1e293b)" },
  { value: "contrast", label: GLASS_PRESET_LABELS.contrast, previewBg: "linear-gradient(135deg, #ffffff, #020617)" },
  { value: "midnight", label: GLASS_PRESET_LABELS.midnight, previewBg: "linear-gradient(135deg, #dbeafe, #07111f)" },
];

const cardSizes: { value: NodeCardSize; label: string; desc: string }[] = [
  { value: "compact", label: "紧凑", desc: "每行可展示更多节点" },
  { value: "comfortable", label: "适中 (默认)", desc: "信息密度与留白平衡" },
  { value: "large", label: "宽松", desc: "更宽阔的卡片视窗" },
];
</script>

<template>
  <section class="panel appearance-panel">
    <div class="panel-header">
      <div>
        <h2>主题模式</h2>
        <p>选择亮色、暗夜或跟随系统。偏好保存在当前浏览器中。</p>
      </div>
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
        <small>{{ mode.desc }}</small>
      </button>
    </div>
  </section>

  <section class="panel appearance-panel">
    <div class="panel-header">
      <div>
        <h2>毛玻璃质感预设</h2>
        <p>调整卡片的色调、对比度和透明度。</p>
      </div>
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
  </section>

  <section class="panel appearance-panel">
    <div class="panel-header">
      <div>
        <h2>首页节点卡片与展示选项</h2>
        <p>调整首页卡片布局尺寸及本地观测节点的展示方式</p>
      </div>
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
        <small>{{ size.desc }}</small>
      </button>
    </div>

    <div class="toggle-list">
      <label class="toggle-row">
        <div>
          <strong>首页展示本地观测节点卡片</strong>
          <small>允许直接从首页卡片点击进入本地 Panel 的离线分析与历史批次</small>
        </div>
        <input v-model="theme.showLocalNode" type="checkbox" />
      </label>

      <label class="toggle-row">
        <div>
          <strong>使用湖景背景</strong>
          <small>湖景随亮色和暗夜主题切换，关闭后使用渐变背景。</small>
        </div>
        <input v-model="theme.lakeBackground" type="checkbox" />
      </label>

      <label class="toggle-row">
        <div>
          <strong>减少动态效果</strong>
          <small>关闭背景漂移和节点状态动画</small>
        </div>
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
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
  padding: 14px 16px;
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

.option-card small {
  font-size: 11.5px;
  opacity: 0.75;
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
  padding: 13px 16px;
  border-radius: 12px;
  background: rgba(148, 163, 184, 0.09);
  cursor: pointer;
}

.dark .toggle-row {
  background: rgba(255, 255, 255, 0.04);
}

.toggle-row div {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.toggle-row strong {
  font-size: 13px;
}

.toggle-row small {
  font-size: 11.5px;
  opacity: 0.72;
}

.toggle-row input {
  width: 18px;
  height: 18px;
  accent-color: #10b981;
}

@media (max-width: 760px) {
  .option-grid.three,
  .option-grid.four {
    grid-template-columns: 1fr;
  }
}
</style>
