<script setup lang="ts">
import { computed } from "vue";
import { ArrowLeft, ArrowUpRight, Database, History, RadioTower } from "@lucide/vue";
import { bytes, date, number, monitorStates, type NodeInfo } from "@/api";
import { panelId, type NodeSnapshot } from "@/composables/useNodeStatus";
import NodeHeading from "./NodeHeading.vue";
import NodeTrend from "./NodeTrend.vue";
import StorageMeters from "./StorageMeters.vue";

const props = defineProps<{ node: NodeInfo; snapshot?: NodeSnapshot; query: { node?: string } }>();
const local = computed(() => props.node.node_id === panelId);
const online = computed(() => props.node.reachability === "online");
const latest = computed(() => props.snapshot?.history?.items[0]);
</script>

<template>
  <article class="node-detail">
    <RouterLink class="glass-action back-link" to="/"><ArrowLeft :size="16" />节点首页</RouterLink>
    <section class="glass-pane detail-section node-summary">
      <NodeHeading :node="node" detail />
      <div v-if="online" class="detail-actions">
        <RouterLink class="glass-action" :to="{ name: 'history', query }">
          <History :size="16" />历史批次
        </RouterLink>
        <RouterLink class="glass-action" :to="{ name: 'analysis', query }">
          流量分析<ArrowUpRight :size="16" />
        </RouterLink>
      </div>
    </section>
    <div class="detail-columns">
      <section class="glass-pane detail-section">
        <h2><RadioTower :size="19" />节点信息</h2>
        <dl>
          <div><dt>连接方式</dt><dd>{{ local ? "本地面板" : node.transport === 'wss' ? "WSS 主动连接" : node.base_url }}</dd></div>
          <div><dt>上次检查</dt><dd>{{ date(node.checked_at) }}</dd></div>
          <template v-if="node.health">
            <div><dt>分析引擎</dt><dd>{{ node.health.analysis_ready ? "就绪" : "未就绪" }}</dd></div>
            <div v-if="!local"><dt>采集服务</dt><dd>{{ node.health.capture_ready ? "就绪" : "未就绪" }}</dd></div>
            <div><dt>TShark</dt><dd>{{ node.health.tshark?.version || node.health.tshark?.message || "—" }}</dd></div>
          </template>
          <div v-if="node.agent_build"><dt>构建版本</dt><dd>{{ node.agent_build }}</dd></div>
        </dl>
        <p v-if="!online" class="status-muted">{{ node.error || "节点暂不可用，等待下一次健康检查。" }}</p>
      </section>
      <section v-if="online" class="glass-pane detail-section">
        <h2><Database :size="19" />存储用量</h2>
        <StorageMeters :snapshot="snapshot" />
        <dl v-if="snapshot?.storage">
          <div><dt>原包文件</dt><dd>{{ bytes(snapshot.storage.usage.used_bytes) }}</dd></div>
          <div><dt>数据库</dt><dd>{{ bytes(snapshot.storage.usage.database_bytes) }}</dd></div>
          <div><dt>磁盘剩余</dt><dd>{{ bytes(snapshot.storage.disk.free_bytes) }} · {{ snapshot.storage.disk.safe ? "水位正常" : "空间不足" }}</dd></div>
        </dl>
        <p v-else-if="snapshot?.storageError" class="status-muted">{{ snapshot.storageError }}</p>
      </section>
    </div>
    <template v-if="online">
      <NodeTrend v-if="latest" :key="latest.capture_id" :node-id="node.node_id" :capture="latest" />
      <section class="glass-pane detail-section">
        <h2><History :size="19" />最近记录</h2>
        <ul v-if="snapshot?.history?.items.length" class="status-records">
          <li v-for="row in snapshot.history.items" :key="row.capture_id">
            <span>{{ row.filename }}<small>{{ date(row.created_at) }}</small></span>
            <span>{{ monitorStates[row.monitor_status ?? ""] || (row.analysis_kind === "monitor" ? "持续监控" : "已完成") }}</span>
            <span>{{ bytes(row.total_byte_count) }}</span>
            <span>{{ number(row.total_packet_count) }} 包</span>
          </li>
        </ul>
        <p v-else class="status-muted" role="status">{{ snapshot?.historyError || (snapshot ? "暂无采集或导入记录" : "正在读取记录…") }}</p>
      </section>
    </template>
  </article>
</template>
