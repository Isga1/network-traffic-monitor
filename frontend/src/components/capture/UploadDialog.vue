<script setup lang="ts">
import { storeToRefs } from "pinia";
import { useWorkspaceStore } from "@/stores/workspace";
const store = useWorkspaceStore();
const {
  view, analysisTab, ipOpened, ipDrill, ipDrillSide, eventDrill, addressEditor, nodes, sourceNodeId, monitorNodeId, captureNodes, monitorPrefix, sourceName, apiPrefix, pageTitle, pageDescription, packetFlowId, recentCaptures, removalTarget, removalNotice, historySelection, historyReport, historySelectionError, historyExportBusy, health, connectionError, error, history, selectableHistory, historyPageSelected, fullHistoryPage, jobs, capture, selectedId, analysisKind, scopeTick, rangeRevision, windowPreset, autoRefresh, monitorQueryBase, analysisRange, scopeRefreshState, scopeError, fixedHistory, chartRange, brushing, chartSelection, loading, captureLoading, flowLoading, trafficLoading, flows, flowSize, historySize, flowSort, historySort, traffic, unfilteredFlowCount, filters, appliedFilters, range, appliedRange, trafficDirection, metric, showUpload, uploadBusy, uploadError, uploadEntries, uploadOptions, uploadReady, fileInput, sourceLabel, localIps, offlineMode, reclaimMetadata, dragging, currentJob, modal, pending, activeFilters, duration, peak, visiblePackets, shownFlowCount, trafficGrainOverride, trafficInterval,
} = storeToRefs(store);
const {
  navigate, recentMonitorNodes, chooseMonitorNode, restoreMonitorNode, openContinuous, scoped, historyVersion, sourceGeneration, nodeRegistryVersion, loadNodes, updateNodes, switchSource, openAnalysis, openRemoteCapture, openIps, drillIp, showEvidence, returnEvents, addressSaved, showPackets, historySelectionVersion, openRemoval, afterRemoval, selectHistory, checkHistory, exportHistory, monitorStates, analysisRoot, updateWindow, scopeRequest, scopeDataVersion, scopeController, flowController, trafficController, cancelAnalysis, monitorSummary, refreshScope, openMonitor, previousFocus, polling, disposed, summaryVersion, flowVersion, trafficVersion, timezone, message, loadHistory, loadJobs, run, timeParams, rangeKey, loadedFlowRange, loadedFlowTick, loadFlows, loadTraffic, selectCapture, applyFilters, resetFilters, applyRange, commitSelection, selectTimeline, pinViewport, interactTimeline, changePreset, resumeLive, sortFlows, sortHistory, chooseFiles, fileChange, dropFile, openUpload, closeUpload, trapFocus, upload, retryUpload, openImport, refresh, pollJobs, initialize, dispose, APIError, request, query, querySignal, importRequestId, number, bytes, date, directions, states, offlineLevel, offlineReason, localIpReason, unknownDirection, checkedPage, nextSort, usePageSize, batchStates, captureSelectionLimit, exportArchive,
} = store;

import Icon from "@/components/common/AppIcon.vue";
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
            <span class="eyebrow">IMPORT CAPTURE</span
            ><button
              class="icon-button"
              :disabled="uploadBusy"
              aria-label="关闭导入窗口"
              @click="closeUpload"
            >
              <Icon name="close" />
            </button>
          </div>
          <h2 id="upload-title">导入抓包文件</h2>
          <p class="modal-description">
            上传后自动解析，生成独立的历史分析批次。
          </p>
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
              <span class="dropzone-icon"
                ><Icon :name="uploadEntries.length ? 'file' : 'upload'" :size="27" /></span
              ><strong>{{ uploadEntries.length ? `已选择 ${uploadEntries.length} 个文件` : "点击选择文件，或拖拽到这里" }}</strong
              ><small>{{
                uploadEntries.length ? "点击重新选择" : `PCAP / PCAPNG · 最多 20 个 · 单文件 ${bytes(health?.limits.max_upload_bytes || 134217728)}`
              }}</small></button
            >
            <ul v-if="uploadEntries.length" class="upload-entries" aria-label="逐文件导入进度">
              <li v-for="entry in uploadEntries" :key="entry.requestId" :data-filename="entry.file.name">
                <div><strong>{{ entry.file.name }}</strong><small>{{ bytes(entry.file.size) }}</small></div>
                <span role="status" :class="{ 'danger-text': entry.validation || entry.error || entry.job?.error }">
                  {{ entry.validation || entry.error || entry.job?.error?.message || (entry.job ? states[entry.job.status] : entry.uploading ? "正在上传…" : "待上传") }}
                  <template v-if="entry.job && entry.job.status !== 'failed'"> · {{ number(entry.job.processed_packets) }} 包</template>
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
            <label class="form-label"
              >来源标签<span>可选</span
              ><input
                v-model="sourceLabel"
                maxlength="120"
                placeholder="例如：服务器日常流量"
                :disabled="uploadBusy || !!uploadOptions" /></label
            ><label class="form-label"
              >本机 IP 或本地网段<span>可选</span
              ><input
                v-model="localIps"
                placeholder="例如 172.18.19.4、192.0.2.0/24、2001:db8::/64"
                :disabled="uploadBusy || !!uploadOptions"
            /></label>
            <p class="field-help">
              留空时方向记为未知。多个 IP 或 CIDR 用逗号或空格分隔。
            </p>
            <label class="form-label">分析模式
              <select v-model="offlineMode" :disabled="uploadBusy || !!uploadOptions">
                <option value="auto">自动降级分析</option>
                <option value="full">完整明细分析</option>
                <option value="summary">仅摘要分析</option>
              </select>
            </label>
            <p class="field-help" v-if="offlineMode === 'auto'">按容量保留逐包索引与会话、仅会话或聚合。</p>
            <p class="field-help" v-else-if="offlineMode === 'full'">申请完整逐包和会话明细。明细额度不足时保留聚合并显示原因。</p>
            <p class="field-help" v-else>保留流量趋势、协议和端点汇总，可按留存原包临时查包。</p>
            <label v-if="offlineMode !== 'summary'" class="form-label">
              <span><input v-model="reclaimMetadata" type="checkbox" :disabled="uploadBusy || !!uploadOptions" />
                允许为本次导入回收其他任务的历史明细（L2）</span>
            </label>
            <div v-if="uploadError" class="notice error" role="alert">
              {{ uploadError }}
            </div>
            <div class="retention-note">
              <Icon name="info" :size="16" /><span
                >原始文件保留
                {{ health?.limits.raw_retention_days || 7 }} 天，或在
                {{ bytes(health?.limits.raw_quota_bytes || 1073741824) }}
                配额不足时提前清理；汇总结果持续保留。</span
              >
            </div>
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
