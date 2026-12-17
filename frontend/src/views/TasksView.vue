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
import EmptyState from "@/components/ui/empty/EmptyState.vue";
</script>

<template>
        <section class="panel tasks-panel">
          <div class="panel-header">
            <div>
              <h2>
                全部导入任务<span class="count-pill">{{ jobs.total }}</span>
              </h2>
              <p>等待解析 → 正在解析 → 导入完成 · 自动刷新</p>
            </div>
            <button class="button small" @click="run(() => loadJobs())">
              <Icon name="refresh" :size="15" />刷新
            </button>
          </div>
          <div class="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>文件 / 任务 ID</th>
                  <th>导入状态</th>
                  <th class="numeric">已读取包数</th>
                  <th>创建时间</th>
                  <th>结果</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="job in jobs.items" :key="job.import_id">
                  <td>
                    <strong>{{ job.filename }}</strong><small class="job-id">{{
                      job.import_id
                    }}</small>
                  </td>
                  <td>
                    <span
                      class="badge"
                      :class="
                        job.status === 'failed'
                          ? 'red'
                          : job.status === 'completed'
                            ? 'green'
                            : 'amber'
                      "
                      ><span
                        v-if="job.status === 'analyzing'"
                        class="spinner tiny"
                      />{{ states[job.status] }}</span
                    >
                  </td>
                  <td class="numeric">{{ number(job.processed_packets) }}</td>
                  <td>{{ date(job.created_at) }}</td>
                  <td>
                    <button
                      v-if="job.capture_id"
                      class="text-button"
                      @click="selectCapture(job.capture_id, '')"
                    >
                      查看分析<Icon name="arrow" :size="15" /></button
                    ><span v-else-if="job.error" class="job-error">{{
                      job.error.message
                    }}</span
                    ><span v-else class="muted">解析完成后可查询</span>
                  </td>
                </tr>
              </tbody>
            </table>
            <EmptyState
              v-if="!jobs.items.length"
              class="empty"
              description="暂无导入任务。"
            />
          </div>
          <div class="table-footer">
            <span>共 {{ jobs.total }} 个任务</span>
            <div class="pagination">
              <button
                :disabled="jobs.offset === 0"
                aria-label="上一页任务"
                @click="run(() => loadJobs(jobs.offset - jobs.limit))"
              >
                ‹</button
              ><span
                >{{ Math.floor(jobs.offset / jobs.limit) + 1 }} /
                {{ Math.max(1, Math.ceil(jobs.total / jobs.limit)) }}</span
              ><button
                :disabled="jobs.offset + jobs.limit >= jobs.total"
                aria-label="下一页任务"
                @click="run(() => loadJobs(jobs.offset + jobs.limit))"
              >
                ›
              </button>
            </div>
          </div>
        </section>

</template>
