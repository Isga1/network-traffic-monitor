<script setup lang="ts">
import type { AddressNote } from "../api";
defineProps<{ ip: string; note?: AddressNote | undefined }>();
const emit = defineEmits<{ edit: [ip: string] }>();
</script>
<template>
  <span class="ip-label">
    <button class="text-button ip-address" type="button" :aria-label="`编辑 IP ${ip} 备注`" @click.stop="emit('edit', ip)">{{ ip }}</button>
    <small v-if="note?.trust === 'trusted'" class="ip-trust">信任</small>
    <small v-else-if="note?.trust === 'watch'" class="ip-watch">关注</small>
    <small v-if="note?.note || note?.labels.length" class="ip-note" :title="note.note">
      {{ [note.note, ...note.labels].filter(Boolean).join(" · ") }}
    </small>
  </span>
</template>
<style scoped>
.ip-label { display: inline-flex; align-items: baseline; gap: 4px; min-width: 0; flex-wrap: wrap; }
.ip-address { overflow-wrap: anywhere; text-align: left; }
.ip-label small.ip-note { max-width: 20ch; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; margin: 0; }
.ip-label small.ip-trust { color: #136c56; margin: 0; }
.ip-label small.ip-watch { color: #8a4d1f; margin: 0; }
</style>
