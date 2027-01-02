<script setup lang="ts">
import { storeToRefs } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
import { offlineLevel, offlineReason } from "@/utils/analysis/offline";
import { bytes, number } from "@/utils/format";
import { states } from "@/utils/labels";
import InfoHint from "@/components/common/InfoHint.vue";
import Icon from "@/components/common/AppIcon.vue";

const store = useWorkspaceStore();
const {
  health, showUpload, uploadBusy, uploadError, uploadEntries, uploadOptions, uploadReady, fileInput,
  sourceLabel, localIps, offlineMode, reclaimMetadata, dragging, modal,
} = storeToRefs(store);
const {
  fileChange, dropFile, closeUpload, trapFocus, upload, retryUpload, openImport,
} = store;

</script>

<template>
    <Teleport to="body"
      ><div v-if="showUpload" class="modal-backdrop" @click.self="closeUpload">
        <section
          ref="modal"
          class="upload-modal"
          role="dialog"
          aria-modal="true"
          aria-labelledby="upload-title"
          tabindex="-1"
          @keydown="trapFocus"
        >
          <div class="modal-header">
            <h2 id="upload-title">导入抓包文件</h2>
            <InfoHint label="导入与原包留存说明">
              每个文件单独解析并生成历史批次。
              <template v-if="health?.limits?.raw_retention_days != null">原包保留目标为 {{ health.limits.raw_retention_days }} 天。</template>
              原包配额<template v-if="health?.limits?.raw_quota_bytes != null">（{{ bytes(health.limits.raw_quota_bytes) }}）</template>不足时可能提前清理，汇总结果保留。
            </InfoHint>
            <button type="button" class="icon-button" :disabled="uploadBusy" aria-label="关闭导入窗口" @click="closeUpload">
              <Icon name="close" />
            </button>
          </div>
          <form @submit.prevent="upload()">
            <input
              ref="fileInput"
              class="visually-hidden"
              type="file"
              multiple
              accept=".pcap,.pcapng"
              :disabled="uploadBusy"
              tabindex="-1"
              @change="fileChange"
            /><button
              type="button"
              class="dropzone"
              :class="{ dragging, 'has-file': uploadEntries.length }"
              :disabled="uploadBusy"
              @click="fileInput?.click()"
              @dragover.prevent="dragging = true"
              @dragleave.prevent="dragging = false"
              @drop.prevent="dropFile"
            >
              <strong><Icon :name="uploadEntries.length ? 'file' : 'upload'" :size="18" />
                {{ uploadEntries.length ? `已选 ${uploadEntries.length} 个文件，重新选择` : "选择或拖入抓包文件" }}
              </strong>
              <small>PCAP / PCAPNG · 最多 20 个<template v-if="health?.limits?.max_upload_bytes != null"> · <span class="whitespace-nowrap">单文件上限 {{ bytes(health.limits.max_upload_bytes) }}</span></template></small>
            </button>
            <ul v-if="uploadEntries.length" class="upload-entries" aria-label="逐文件导入进度">
              <li v-for="entry in uploadEntries" :key="entry.requestId" :data-filename="entry.file.name">
                <div><strong>{{ entry.file.name }}</strong><small>{{ bytes(entry.file.size) }}</small></div>
                <span role="status" :class="{ 'danger-text': entry.validation || entry.error || entry.job?.error }">
                  {{ entry.validation || entry.error || entry.job?.error?.message || (entry.job ? states[entry.job.status] : entry.uploading ? "正在上传…" : "待上传") }}
                  <template v-if="entry.job && entry.job.status !== 'failed' && entry.job.processed_packets != null"> · {{ number(entry.job.processed_packets) }} 包</template>
                  <template v-if="entry.job?.offline_analysis?.published">
                    · {{ offlineLevel[entry.job.offline_analysis.published] }}
                    <template v-if="entry.job.offline_analysis.reason"> · {{ offlineReason(entry.job.offline_analysis.reason) }}</template>
                  </template>
                </span>
                <button v-if="!entry.validation && (entry.error || entry.job?.status === 'failed')" type="button" class="text-button"
                  :aria-label="`重试 ${entry.file.name}`" :disabled="uploadBusy" @click="retryUpload(entry)">重试</button>
                <button v-if="entry.job?.status === 'completed' && entry.job.capture_id" type="button" class="text-button"
                  :aria-label="`查看 ${entry.file.name}`" :disabled="uploadBusy" @click="openImport(entry)">查看</button>
              </li>
            </ul>
            <div v-if="uploadError" class="notice error" role="alert">{{ uploadError }}</div>
            <div class="form-label">
              <label for="import-label">来源标签（可选）</label>
              <input id="import-label" v-model="sourceLabel" maxlength="120" placeholder="例如服务器日常流量"
                :disabled="uploadBusy || !!uploadOptions" />
            </div>
            <div class="form-label">
              <label for="import-ips">本机 IP 或本地网段（可选）</label>
              <InfoHint label="方向判定说明">留空时方向记为未知。多个 IP 或 CIDR 用逗号或空格分隔。</InfoHint>
              <input id="import-ips" v-model="localIps" placeholder="172.18.19.4, 192.0.2.0/24, 2001:db8::/64"
                :disabled="uploadBusy || !!uploadOptions" />
            </div>
            <div class="form-label">
              <label for="import-mode">分析模式</label>
              <InfoHint label="分析明细说明">
                <template v-if="offlineMode === 'auto'">按容量保留逐包索引与会话、仅会话或聚合。</template>
                <template v-else-if="offlineMode === 'full'">申请完整逐包和会话明细。额度不足时保留聚合并显示原因。</template>
                <template v-else>保留流量趋势、协议和端点汇总，可按留存原包临时查包。</template>
              </InfoHint>
              <select id="import-mode" v-model="offlineMode" :disabled="uploadBusy || !!uploadOptions">
                <option value="auto">自动降级分析</option>
                <option value="full">完整明细分析</option>
                <option value="summary">仅摘要分析</option>
              </select>
            </div>
            <label v-if="offlineMode !== 'summary'" class="form-label reclaim-option">
              <input v-model="reclaimMetadata" type="checkbox" :disabled="uploadBusy || !!uploadOptions" />
              允许为本次导入回收其他任务的历史明细（L2）
            </label>
            <div class="modal-actions">
              <button
                type="button"
                class="button"
                :disabled="uploadBusy"
                @click="closeUpload"
              >
                关闭</button
              ><button
                type="submit"
                class="button primary"
                :disabled="!uploadReady.length || uploadBusy"
              >
                <span v-if="uploadBusy" class="spinner" /><Icon
                  v-else
                  name="upload"
                  :size="17"
                />{{ uploadBusy ? "正在上传…" : "开始导入" }}
              </button>
            </div>
          </form>
        </section>
      </div></Teleport
    >
</template>
