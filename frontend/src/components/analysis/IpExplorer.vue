<script setup lang="ts">
import ParticipationNote from "./ParticipationNote.vue";
import { onUnmounted, reactive, ref, watch } from "vue";
import { APIError, bytes, date, number, querySignal, request, type IPStats, type Page, type Trust } from "../../api/index";
import type { TimeRange } from "../../analysis-time";
import { checkedPage, nextSort, usePageSize, type Sort } from "../../table-query";
import IpLabel from "./IpLabel.vue";
import GeoIpProvenance from "./GeoIpProvenance.vue";
import PageControls from "../common/PageControls.vue";
import SortHeader from "../common/SortHeader.vue";
import CoverageBanner from "../capture/CoverageBanner.vue";

const props = defineProps<{ root: string; scope: TimeRange; tick: number; revision: number; active: boolean }>();
const emit = defineEmits<{ drill: [ip: string, target: "overview" | "packets", side: "remote" | "source" | "destination" | "any"]; edit: [ip: string] }>();
type Result = Page<IPStats> & { window_packets: number; unassigned_packets: number };
const page = ref<Result>();
const view = ref<"remote" | "source" | "destination" | "endpoints">("remote");
const filter = reactive({ ip: "", trust: "" as Trust | "", min_flows: "", min_packets: "", min_bytes: "" });
const applied = reactive({ ...filter });
const sort = ref<Sort | null>(null);
const size = usePageSize("ips", 20);
const busy = ref(false), error = ref("");
let generation = 0;
let controller: AbortController | undefined;
let pending = false;
async function load(offset = 0, automatic = false) {
  const current = ++generation;
  controller?.abort();
  controller = new AbortController();
  const signal = querySignal(controller.signal);
  pending = true;
  if (!automatic) busy.value = true;
  try {
    const selection = sort.value;
    const data = await checkedPage((pageOffset) => request<Result>(props.root + "/ips/query", {
      signal,
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ view: view.value, ip: applied.ip || null, trust: applied.trust || null,
        min_flows: applied.min_flows || null, min_packets: applied.min_packets || null, min_bytes: applied.min_bytes || null,
        start: props.scope.start || null, end: props.scope.end || null, limit: size.value,
        offset: pageOffset, ...selection }),
    }), offset, selection);
    if (current === generation) {
      page.value = data as Result;
      error.value = "";
    }
  } catch (reason) {
    if (current !== generation) return;
    error.value = reason instanceof APIError && reason.status === 404
      ? "节点未提供 IP 统计，请检查 Agent 版本或当前数据来源。"
      : reason instanceof Error ? reason.message : "IP 统计查询失败";
    if (reason instanceof APIError && reason.status === 410) page.value = undefined;
  } finally {
    if (current === generation) {
      busy.value = false;
      pending = false;
    }
  }
}
function apply() {
  Object.assign(applied, filter, { ip: filter.ip.trim() });
  void load();
}
function order(key?: string) {
  sort.value = key ? nextSort(sort.value, key) : null;
  void load();
}
function drill(ip: string, target: "overview" | "packets") {
  emit("drill", ip, target, view.value === "endpoints" ? "any" : view.value);
}
watch(() => [props.active, props.root, props.tick, props.revision] as const, ([active, root, , revision], old) => {
  if (!active) {
    generation++;
    controller?.abort();
    pending = busy.value = false;
    return;
  }
  if (pending && old?.[0] && old[1] === root && old[3] === revision) return;
  if (!old || old[1] !== root) page.value = undefined;
  void load(old?.[3] === revision ? (page.value?.offset ?? 0) : 0, !!page.value);
}, { immediate: true });
onUnmounted(() => {
  generation++;
  controller?.abort();
});
</script>
<template>
  <section class="panel ip-explorer">
    <div class="panel-header">
      <div><h2>IP 维度统计</h2><p>双向五元组按选区跨分段去重。入站、出站使用已保存的包方向。</p></div>
      <button class="button small" @click="emit('edit', '')">IP 地址簿</button>
    </div>
    <GeoIpProvenance :datasets="page?.geoip_status" />
    <form class="flow-filters" @submit.prevent="apply">
      <select v-model="view" aria-label="IP 统计视角" @change="load()">
        <option value="remote">远端 IP</option><option value="source">源地址</option>
        <option value="destination">目的地址</option><option value="endpoints">全部端点</option>
      </select>
      <input v-model="filter.ip" aria-label="聚合 IP 精确筛选" placeholder="精确 IP" maxlength="45" />
      <select v-model="filter.trust" aria-label="信任筛选">
        <option value="">全部标记</option><option value="neutral">普通</option>
        <option value="trusted">信任</option><option value="watch">关注</option>
      </select>
      <input v-model="filter.min_flows" type="number" min="0" step="1" placeholder="最少五元组" aria-label="最少五元组" />
      <input v-model="filter.min_packets" type="number" min="0" step="1" placeholder="最少包数" aria-label="最少包数" />
      <input v-model="filter.min_bytes" type="number" min="0" step="1" placeholder="最少字节数" aria-label="最少字节数" />
      <button class="button small" type="submit" :disabled="busy">筛选 IP</button>
      <button v-if="sort" class="text-button" type="button" @click="order()">默认顺序</button>
    </form>
    <p v-if="view === 'remote'" class="muted attribution">单侧匹配本机 IP 的包计入远端。两侧均匹配、均未匹配或缺少地址的包计为未归属。</p>
    <p v-if="view === 'endpoints'" class="muted attribution">一个包可以计入两个不同 IP。各行包数可用于端点分析。</p>
    <ParticipationNote :evidence="page?.participation" :empty="page?.total === 0" />
    <CoverageBanner v-if="page?.coverage?.partial_metadata" :coverage="page.coverage" />
    <p v-if="error" class="notice error" role="alert">{{ error }}</p>
    <p v-if="!page && busy" class="empty" role="status">正在读取 IP 统计…</p>
    <template v-if="page">
      <div class="table-scroll">
        <table aria-label="IP 统计">
          <thead><tr>
            <SortHeader :sort="sort" :columns="[{ key:'ip', label:'IP' }]" @sort="order" />
            <SortHeader :sort="sort" :columns="[{ key:'flow_count', label:'五元组' }]" @sort="order" />
            <SortHeader :sort="sort" :columns="[{ key:'packet_count', label:'包数' }, { key:'byte_count', label:'字节数' }]" @sort="order" />
            <th>入站 / 出站</th>
            <SortHeader :sort="sort" :columns="[{ key:'first_seen', label:'首次' }, { key:'last_seen', label:'末次' }]" @sort="order" />
            <th>下钻</th>
          </tr></thead>
          <tbody><tr v-for="row in page.items" :key="row.ip">
            <td><IpLabel :ip="row.ip" :note="row.address_notes?.[row.ip]" :geo="row.address_geo?.[row.ip]" @edit="emit('edit', $event)" /><small v-if="row.local">本机</small></td>
            <td>{{ number(row.flow_count) }}</td>
            <td>{{ number(row.packet_count) }} 包<small>{{ bytes(row.byte_count) }}</small></td>
            <td>
              <div>入 {{ number(row.inbound_packets) }} 包 · {{ bytes(row.inbound_bytes) }}</div>
              <div>出 {{ number(row.outbound_packets) }} 包 · {{ bytes(row.outbound_bytes) }}</div>
              <small v-if="row.unknown_packets">方向未知 {{ number(row.unknown_packets) }} 包</small>
            </td>
            <td>{{ date(row.first_seen) }}<small>{{ date(row.last_seen) }}</small></td>
            <td>
              <button class="text-button" @click="drill(row.ip, 'overview')">查看会话</button>
              <button class="text-button" @click="drill(row.ip, 'packets')">查看报文</button>
            </td>
          </tr></tbody>
        </table>
        <p v-if="!page.items.length" class="empty">当前筛选没有可显示的 IP。</p>
      </div>
      <div class="table-footer">
        <span>窗口 {{ number(page.window_packets) }} 包 · 未归属 {{ number(page.unassigned_packets) }} 包</span>
        <PageControls label="IP" :page="page" :size="size" :busy="busy"
          @page="load($event)" @size="size = $event; load()" />
      </div>
    </template>
  </section>
</template>
<style scoped>
.attribution { padding: 0 16px; font-size: 12px; }
.ip-explorer table small { display: block; }
.ip-explorer input[type=number] { width: 7rem; min-width: 0; }
</style>
