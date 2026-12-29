<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import type { IndexedField, InteractionSource } from "@/utils/packets/fields";

const props = defineProps<{
  entry: IndexedField | null;
  offset: number | null;
  source: InteractionSource;
  point: { x: number; y: number };
  peers: IndexedField[];
  byteValue?: number;
}>();
const box = ref<HTMLElement | null>(null),
  height = ref(170),
  viewport = ref({ width: window.innerWidth, height: window.innerHeight });
const position = computed(() => ({
  left:
    Math.max(
      8,
      Math.min(
        props.point.x + 14,
        viewport.value.width - Math.min(340, viewport.value.width - 16) - 8,
      ),
    ) + "px",
  top:
    Math.max(
      8,
      Math.min(props.point.y + 14, viewport.value.height - height.value - 8),
    ) + "px",
}));
const value = computed(() => {
  const node = props.entry?.node;
  const text = node
    ? (node.display_value ?? node.raw_value ?? node.label)
    : props.byteValue == null
      ? "—"
      : `0x${props.byteValue.toString(16).padStart(2, "0")}`;
  return text.length > 140 ? text.slice(0, 140) + "…" : text;
});
function resize() {
  viewport.value = { width: window.innerWidth, height: window.innerHeight };
}
async function measure() {
  await nextTick();
  if (box.value) height.value = box.value.offsetHeight;
}
watch(
  () => [props.entry, props.offset, props.peers.length],
  () => void measure(),
);
onMounted(() => {
  void measure();
  window.addEventListener("resize", resize);
});
onUnmounted(() => window.removeEventListener("resize", resize));
</script>
<template>
  <Teleport to="body"
    ><aside
      ref="box"
      role="tooltip"
      id="packet-field-tooltip"
      class="field-tooltip"
      :style="position"
      :data-source="source"
    >
      <strong>{{ entry?.node.name || "未匹配可靠字段" }}</strong><small
        >协议 {{ entry?.protocol || "—" }} ·
        {{ source === "tree" ? "协议树" : source === "hex" ? "Hex" : "ASCII" }}
        预览</small
      >
      <div class="tooltip-value">值：{{ value || "（空值）" }}</div>
      <div v-if="entry?.range">
        偏移 {{ entry.range.start }} · 长度
        {{ entry.range.end - entry.range.start }} B<span
          v-if="entry.node.byte_mapping.bit_positions.length"
        >
          · 位 {{ entry.node.byte_mapping.bit_positions.join("、") }}（最高位为
          0）</span
        >
      </div>
      <div v-else-if="entry">
        <div>偏移不可定位 · 报告长度 {{ entry.node.length ?? "—" }} B</div>
        {{ entry.node.byte_mapping.reason || "没有可靠的捕获字节映射" }}
      </div>
      <div v-else>偏移 {{ offset }} · 长度 1 B，仅预览该字节</div>
      <div v-if="peers.length" class="tooltip-peers">
        同等精度：{{
          peers
            .slice(0, 4)
            .map((entry) => entry.node.name)
            .join("、")
        }}<span v-if="peers.length > 4">等 {{ peers.length }} 项</span>
      </div>
      <p>悬停仅预览；点击可锁定，移开恢复原选中。</p>
    </aside></Teleport
  >
</template>
