<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { number, type ProtocolNode } from "../api";
const props = defineProps<{
  data: Uint8Array;
  field: ProtocolNode | null;
  selectionRevision: number;
  scrollHeight?: number;
}>();
defineEmits<{ selectByte: [offset: number] }>();
const offset = ref(0),
  pageSize = 256;
watch(
  () => props.data,
  () => {
    offset.value = 0;
  },
);
watch(
  () => [props.field, props.selectionRevision],
  () => {
    const field = props.field;
    if (
      field?.byte_mapping.available &&
      field.position != null &&
      field.position >= 0 &&
      field.position < props.data.length &&
      field.length
    )
      offset.value = Math.floor(field.position / pageSize) * pageSize;
  },
  { immediate: true },
);
const rows = computed(() => {
  const result = [];
  for (
    let index = offset.value;
    index < Math.min(props.data.length, offset.value + pageSize);
    index += 16
  )
    result.push({
      offset: index,
      bytes: Array.from(props.data.slice(index, index + 16)),
    });
  return result;
});
function highlighted(index: number) {
  return (
    props.field?.byte_mapping.available &&
    props.field.position != null &&
    props.field.length != null &&
    props.field.position >= 0 &&
    index >= props.field.position &&
    index < props.field.position + props.field.length
  );
}
function ascii(value: number) {
  return value >= 32 && value <= 126 ? String.fromCharCode(value) : ".";
}
</script>
<template>
  <div class="hex-view">
    <div class="hex-heading">
      <span>偏移</span><span>HEX</span><span>ASCII</span>
    </div>
    <div
      class="hex-scroll"
      :style="{ height: (scrollHeight || 302) + 'px' }"
      tabindex="0"
      aria-label="实际捕获字节 Hex 和 ASCII"
    >
      <div v-for="row in rows" :key="row.offset" class="hex-row">
        <span class="hex-offset">{{
          row.offset.toString(16).padStart(8, "0")
        }}</span>
        <span class="hex-bytes"
          ><button
            v-for="(value, index) in row.bytes"
            :key="index"
            :class="{
              highlighted: highlighted(row.offset + index),
              'byte-gap': index === 8,
            }"
            :title="`偏移 ${row.offset + index} · ${value}`"
            :aria-label="`选择字节 ${row.offset + index}`"
            type="button"
            @click="$emit('selectByte', row.offset + index)"
          >
            {{ value.toString(16).padStart(2, "0") }}
          </button></span
        >
        <span class="hex-ascii"
          ><button
            v-for="(value, index) in row.bytes"
            :key="index"
            :class="{ highlighted: highlighted(row.offset + index) }"
            :aria-label="`选择 ASCII 字节 ${row.offset + index}`"
            type="button"
            @click="$emit('selectByte', row.offset + index)"
          >
            {{ ascii(value) }}
          </button></span
        >
      </div>
      <div v-if="!data.length" class="empty">该包未捕获任何字节</div>
    </div>
    <div class="hex-pagination">
      <span
        >实际捕获 {{ number(data.length) }} B<span v-if="data.length">
          · {{ offset }}–{{
            Math.min(data.length, offset + pageSize) - 1
          }}</span
        ></span
      >
      <div class="pagination">
        <button
          :disabled="offset === 0"
          aria-label="上一页字节"
          @click="offset -= pageSize"
        >
          ‹</button
        ><span
          >{{ Math.floor(offset / pageSize) + 1 }} /
          {{ Math.max(1, Math.ceil(data.length / pageSize)) }}</span
        ><button
          :disabled="offset + pageSize >= data.length"
          aria-label="下一页字节"
          @click="offset += pageSize"
        >
          ›
        </button>
      </div>
    </div>
  </div>
</template>
