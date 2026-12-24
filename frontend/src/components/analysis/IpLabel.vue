<script setup lang="ts">
import { computed } from "vue";
import type { AddressGeo, AddressNote } from "../../api/index";
const props = defineProps<{ ip: string; note?: AddressNote; geo?: AddressGeo }>();
const emit = defineEmits<{ edit: [ip: string] }>();
const kinds = { unknown: "归属未知", private: "私有地址", loopback: "回环地址", link_local: "链路本地",
  reserved: "保留地址", multicast: "组播地址", unspecified: "未指定地址", shared: "共享地址" };
const geoLabel = computed(() => {
  const geo = props.geo;
  if (!geo) return "";
  if (geo.kind !== "public") return kinds[geo.kind];
  return [geo.country_code, geo.asn ? `AS${geo.asn}` : null, geo.organization].filter(Boolean).join(" · ");
});
</script>
<template>
  <span class="ip-label">
    <button class="text-button ip-address" type="button" :aria-label="`编辑 IP ${ip} 备注`" @click.stop="emit('edit', ip)">{{ ip }}</button>
    <small v-if="note?.trust === 'trusted'" class="ip-trust">信任</small>
    <small v-else-if="note?.trust === 'watch'" class="ip-watch">关注</small>
    <small v-if="note?.note || note?.labels.length" class="ip-note" :title="note.note">
      {{ [note.note, ...note.labels].filter(Boolean).join(" · ") }}
    </small>
    <small v-if="geoLabel" class="ip-geo" :title="[geo?.country_name, geoLabel].filter(Boolean).join(' · ')">{{ geoLabel }}</small>
  </span>
</template>
<style scoped>
.ip-label { display: inline-flex; align-items: baseline; gap: 4px; min-width: 0; flex-wrap: wrap; }
.ip-address { overflow-wrap: anywhere; text-align: left; }
.ip-label small.ip-note { max-width: 20ch; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin: 0; }
.ip-label small.ip-trust { color: var(--green); margin: 0; }
.ip-label small.ip-watch { color: var(--warning); margin: 0; }
.ip-label small.ip-geo { max-width: 24ch; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin: 0; color: var(--secondary); }
</style>
