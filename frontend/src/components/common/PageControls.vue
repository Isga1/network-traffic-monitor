<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { pageSizes } from "@/composables/useTableQuery";
import { number } from "@/utils/format";

const props = defineProps<{
  page: { offset: number; total: number; limit: number };
  size: number;
  label: string;
  busy?: boolean;
}>();
const emit = defineEmits<{ page: [offset: number]; size: [size: number] }>();
const last = computed(() => Math.max(1, Math.ceil(props.page.total / props.page.limit)));
const current = computed(() => Math.min(last.value, 1 + Math.floor(props.page.offset / props.page.limit)));
const input = ref(current.value);
watch(current, (value) => { input.value = value; });
function go(page: number) {
  const bounded = Math.min(last.value, Math.max(1, Number.isFinite(page) ? Math.trunc(page) : current.value));
  input.value = bounded;
  if (bounded !== current.value || props.page.offset >= props.page.total && props.page.offset > 0) {
    emit("page", (bounded - 1) * props.size);
  }
}
</script>
<template>
  <div class="pagination table-pagination" :aria-label="`${label}分页`">
    <label>每页 <select :value="size" :disabled="busy" :aria-label="`${label}每页条数`"
      @change="emit('size', Number(($event.target as HTMLSelectElement).value))">
      <option v-for="count in pageSizes" :key="count" :value="count">{{ count }}</option>
    </select></label>
    <button :disabled="busy || current <= 1" :aria-label="`首页${label}`" @click="go(1)">«</button>
    <button :disabled="busy || current <= 1" :aria-label="`上一页${label}`" @click="go(current - 1)">‹</button>
    <span>{{ current }} / {{ last }}</span>
    <button :disabled="busy || current >= last" :aria-label="`下一页${label}`" @click="go(current + 1)">›</button>
    <button :disabled="busy || current >= last" :aria-label="`末页${label}`" @click="go(last)">»</button>
    <form @submit.prevent="go(input)">
      <input v-model.number="input" type="number" step="1" :disabled="busy" :aria-label="`${label}跳转页码`" />
      <button :disabled="busy" type="submit">跳页</button>
    </form>
    <small>共 {{ number(page.total) }} 条</small>
  </div>
</template>
<style scoped>
.table-pagination { flex-wrap: wrap; justify-content: flex-end; gap: 6px; }
.table-pagination label, .table-pagination form { display: flex; align-items: center; gap: 4px; }
.table-pagination input { width: 4rem; min-width: 0; }
.table-pagination form button { width: auto; padding-inline: 7px; }
</style>
