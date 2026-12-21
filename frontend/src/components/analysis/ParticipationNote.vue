<script setup lang="ts">
import type { Participation } from "../../api/index";
defineProps<{ evidence?: Participation; empty?: boolean }>();
const sources: Record<string,string> = {
  buckets: "流量时间桶", flows: "分段会话与边界报文", ips: "IP · 会话与报文",
  packets: "常驻逐包索引", insights: "协议汇总与报文", alerts: "已保存告警窗口",
  replay: "原包临时解析", replay_l1: "截断原包临时解析",
};
const states = { complete: "完整", partial: "部分可用", unavailable: "不可用", unknown: "时间覆盖未知" };
const stamp = (seconds: number) => new Date(seconds * 1000).toISOString();
</script>
<template>
  <details v-if="evidence" class="participation" :data-status="evidence.status">
    <summary>
      {{ sources[evidence.source] || evidence.source }} · {{ states[evidence.status] }} ·
      {{ evidence.known_count }} {{ evidence.source === 'buckets' ? '个有效桶' : evidence.source === 'alerts' ? '条留存事件' : '个可用分段' }}
      · {{ evidence.grain ? evidence.grain + ' 秒粒度' : '按选区统计' }}
      <span v-if="empty && evidence.source !== 'alerts' && evidence.status !== 'unavailable'"> · 可用范围内无匹配</span>
      <span v-if="evidence.status === 'partial' || evidence.missing_count"> · 统计仅含可用部分</span>
    </summary>
    <p>请求范围 [{{ evidence.requested[0] || '起始' }}, {{ evidence.requested[1] || '末尾' }})</p>
    <p v-if="evidence.unknown_count">{{ evidence.unknown_count }} 段只有历史记录，无法确认连续覆盖。</p>
    <p v-if="evidence.missing_count">{{ evidence.missing_count }} 段缺少本项统计所需的数据。</p>
    <p v-if="evidence.source === 'alerts'">仅列出与选区相交的留存事件，无告警记录不代表全程完成检测。</p>
    <p v-if="evidence.ranges.length">已确认参与区间（UTC，含起点、不含终点）</p>
    <ol><li v-for="([start,end], i) in evidence.ranges" :key="i">{{ stamp(start) }} — {{ stamp(end) }}</li></ol>
    <p v-if="evidence.truncated">区间过多，已截断显示，请缩小范围。</p>
  </details>
</template>
<style scoped>
.participation { padding: 9px 16px; font-size: 12px; overflow-wrap: anywhere; color: var(--warning); }
.participation[data-status="complete"] { color: var(--green); }
summary { cursor: pointer; }
ol { max-height: 140px; overflow: auto; }
</style>
