<script setup lang="ts">
import { computed } from "vue";
import type { GeoIpStatus } from "../../api/index";

const props = defineProps<{ datasets?: GeoIpStatus | null }>();
const entries = computed(() => {
  const datasets = props.datasets;
  if (!datasets) return [];
  return (["country", "asn"] as const).flatMap((key) => {
    const dataset = datasets[key];
    if (dataset.state === "disabled") return [];
    const label = key === "country" ? "国家／地区" : "ASN";
    const description = dataset.state === "unavailable" ? "数据库不可用"
      : `${dataset.version}（${dataset.updated_at?.slice(0, 10)} UTC${dataset.state === "stale" ? "，更新失败，沿用上一版" : ""}）`;
    return [{ label, description }];
  });
});
</script>

<template>
  <p v-if="entries.length" class="batch-toolbar" aria-label="IP 数据来源">
    <span v-for="entry in entries" :key="entry.label">{{ entry.label }} {{ entry.description }}</span>
    <span>按地址估计位置</span>
    <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP</a>
  </p>
</template>
