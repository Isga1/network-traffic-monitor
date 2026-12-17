<script setup lang="ts">
import { computed, ref } from "vue";
import type { AxisRange } from "../../analysis-time";
const props = defineProps<{
  axis: AxisRange; width: number; left: number; right: number;
  layers: Record<string, [number, number][]>; truncated?: boolean;
}>();
const more = ref(false);
const names: Record<string,string> = {
  packets: "逐包", flows: "会话", L0: "完整包", L1: "截断包", aggregate: "聚合",
  raw_missing: "原包丢失", gap: "中断", pending: "待解析", expired: "已过期",
  unavailable: "未知", observed_partial: "部分值",
};
const percent = (s: number) => Math.max(0, Math.min(100, (s*1000-props.axis.start)*100/(props.axis.end-props.axis.start)));
const rows = computed(() => Object.entries(names).flatMap(([key,label]) => {
  const spans = (props.layers[key] || []).map(([a,b]) => ({
    start: percent(a), end: percent(b), title: new Date(a*1000).toISOString()+" — "+new Date(b*1000).toISOString(),
  })).filter(v => v.start < v.end);
  if (key !== "packets" && (!more.value || (!spans.length && !["flows","L0","L1","aggregate"].includes(key)))) return [];
  return [{ key, label, spans }];
}));
</script>
<template>
  <section class="bands" aria-label="视窗留存分布">
    <div v-for="row in rows" :key="row.key" class="band">
      <span :style="{width:left+'px'}">{{ row.label }}</span>
      <div class="track" :class="row.key" :style="{marginRight: (width-right)+'px'}">
        <i v-for="(span,i) in row.spans" :key="i" :title="row.label+' '+span.title"
          :style="{left:span.start+'%', width:(span.end-span.start)+'%'}"/>
      </div>
    </div>
    <button type="button" class="text-button" :aria-expanded="more" @click="more=!more">
      {{more ? '收起留存分层' : '展开留存分层'}}
    </button>
    实线为已确认区间，斜纹表示缺失或未确认。
    <span v-if="more">逐包支持精确筛选，原包用于协议树和字节，截断包仅含保留部分。聚合按剩余粒度提供。</span>
    <strong v-if="truncated">区间过多，请缩小范围。</strong>
  </section>
</template>
<style scoped>
.bands { font-size: 11px; color: var(--muted); margin-bottom: 8px; }
.band { display:flex; align-items:center; line-height:18px; }
.track { flex:1; height:7px; position:relative; background:repeating-linear-gradient(120deg,#859b942b 0 2px,transparent 2px 5px); }
i { position:absolute; height:100%; background:var(--green); }
.L0 i,.L1 i,.aggregate i { background:#4d82ac; }
.gap i,.raw_missing i,.expired i { background:#ba573e; }
.pending i,.unavailable i,.observed_partial i { background:#ae822d; }
button { margin-right:8px; font-size:11px; }
</style>
