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
import PageControls from "@/components/common/PageControls.vue";
import SortHeader from "@/components/common/SortHeader.vue";
defineProps<{ readonly?: boolean }>();
</script>

<template>
        <section class="panel history-panel">
          <div class="panel-header">
            <div>
              <h2>
                批次与监控任务<span class="count-pill">{{ history.total }}</span>
              </h2>
              <p>持续监控按已解析累计包数排序，逐包留存量随存储策略变化。</p>
            </div>
            <button v-if="historySort" class="text-button" @click="sortHistory()">默认顺序</button>
            <button class="button small" @click="run(() => loadHistory())">
              <Icon name="refresh" :size="15" />刷新
            </button>
          </div>
          <p v-if="removalNotice" class="notice success" role="status">
            {{ removalNotice }}
          </p>
          <div v-if="readonly" class="batch-toolbar">
            <span>当前节点 · {{ sourceName }}</span>
            <RouterLink class="text-button" :to="{ name: 'history', query: sourceNodeId ? { node: sourceNodeId } : {} }">
              前往后台管理批次<Icon name="arrow" :size="14" />
            </RouterLink>
          </div>
          <div v-else class="batch-toolbar">
            <span>已选 {{ historySelection.size }} / {{ captureSelectionLimit }} 个批次 · {{ sourceName }} · 跨页保留</span>
            <button class="button small" type="button" :disabled="!historySelection.size || historyExportBusy" @click="exportHistory">
              {{ historyExportBusy ? "正在归档…" : "导出所选抓包" }}
            </button>
            <button class="button small" type="button" :disabled="!historySelection.size || historyExportBusy"
              @click="openRemoval([...historySelection.values()], 'raw', true)">批量清理原包</button>
            <button class="button small danger-text" type="button" :disabled="!historySelection.size || historyExportBusy"
              @click="openRemoval([...historySelection.values()], 'batch', true)">批量删除批次</button>
            <button v-if="historySelection.size" class="text-button" type="button" @click="historySelection.clear(); historySelectionError = ''">取消选择</button>
          </div>
          <p v-if="historySelectionError" class="notice error" role="alert">{{ historySelectionError }}</p>
          <details v-if="historyReport.length" open class="batch-report" aria-label="批次处理结果">
            <summary>处理结果 · {{ historyReport.filter((item) => item.status === 'completed').length }} / {{ historyReport.length }} 项完成</summary>
            <ul><li v-for="item in historyReport" :key="item.capture_id">
              {{ item.filename || item.capture_id }} · {{ batchStates[item.status] }}<span v-if="item.message"> · {{ item.message }}</span>
            </li></ul>
          </details>
          <div class="table-scroll">
            <table>
              <thead>
                <tr>
                  <th v-if="!readonly" class="batch-checkbox"><input type="checkbox" aria-label="选择当前页批次"
                    :checked="fullHistoryPage" :indeterminate="historyPageSelected > 0 && !fullHistoryPage"
                    :disabled="!selectableHistory.length || historyExportBusy"
                    @change="checkHistory($event, selectableHistory)" /></th>
                  <th>抓包文件</th>
                  <th>来源 / 本机 IP</th>
                  <SortHeader :sort="historySort" :columns="[{ key:'packet_count', label:'数据包' }]" @sort="sortHistory" />
                  <th class="numeric">双向会话</th>
                  <SortHeader :sort="historySort" :columns="[{ key:'created_at', label:'创建时间' }, { key:'file_size', label:'文件大小' }]" @sort="sortHistory" />
                  <th></th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="item in history.items" :key="item.capture_id">
                  <td v-if="!readonly" class="batch-checkbox"><input v-if="item.analysis_kind !== 'monitor'" type="checkbox"
                    :aria-label="`选择批次 ${item.filename}`" :checked="historySelection.has(item.capture_id)"
                    :disabled="historyExportBusy" @change="checkHistory($event, [item])" /></td>
                  <td>
                    <div class="history-filename">
                      <Icon name="file" :size="20" />
                      <div>
                        <strong>{{ item.filename }}</strong>
                        <small v-if="item.analysis_kind === 'monitor'">{{ monitorStates[item.monitor_status || ''] || item.monitor_status || '持续监控' }}</small>
                        <small v-if="item.retained">
                          <template v-if="item.raw_available">原包 {{ number(item.retained.full_raw_segments) }} 段 · 截断 {{ number(item.retained.truncated_raw_segments) }} 段 · 文件 {{ bytes(item.retained.raw_file_bytes) }}</template>
                          <template v-else>当前无留存原包</template>
                        </small>
                        <small v-else-if="item.analysis_kind !== 'monitor'"
                          >{{ bytes(item.file_size) }} ·
                          {{
                            item.removal_pending
                              ? "清理待恢复，可重试"
                              : item.raw_available
                                ? "原包已保留"
                                : "原包已清理"
                          }}</small
                        >
                        <small v-else>{{ item.raw_available ? '原包已保留' : '当前无留存原包' }}</small>
                      </div>
                    </div>
                  </td>
                  <td>
                    <div>{{ item.source_label || "手动导入" }}</div>
                    <small>{{
                      item.local_ips.join("、") || "未指定本机 IP"
                    }}</small>
                  </td>
                  <td class="numeric">
                    <template v-if="item.count_basis === 'cumulative_published_segments'">
                      累计 {{ number(item.total_packet_count) }} 包 · {{ bytes(item.total_byte_count) }}
                      <template v-if="item.retained">
                        <small>逐包留存 {{ number(item.retained.packet_index_packets) }} 包 · {{ bytes(item.retained.packet_index_frame_bytes) }} 帧字节</small>
                        <small v-if="item.retained.flow_only_segments">有会话无逐包 {{ number(item.retained.flow_only_segments) }} 段</small>
                        <small v-if="item.retained.aggregate_only_segments || item.retained.unavailable_statistics_segments">
                          <template v-if="item.retained.aggregate_only_segments">仅聚合 {{ number(item.retained.aggregate_only_segments) }} 段</template>
                          <template v-if="item.retained.aggregate_only_segments && item.retained.unavailable_statistics_segments"> · </template>
                          <template v-if="item.retained.unavailable_statistics_segments">无统计 {{ number(item.retained.unavailable_statistics_segments) }} 段</template>
                        </small>
                      </template>
                    </template>
                    <template v-else>
                      {{ number(item.total_packet_count) }}
                      <small v-if="item.analysis_kind === 'monitor'">可查量（旧版节点）</small>
                    </template>
                  </td>
                  <td class="numeric">{{ item.flow_count == null ? "打开分析查看" : number(item.flow_count) }}</td>
                  <td>{{ date(item.created_at) }}<small v-if="item.analysis_kind !== 'monitor'">{{ bytes(item.file_size) }}</small></td>
                  <td>
                    <button
                      class="text-button"
                      @click="selectCapture(item.capture_id, sourceNodeId, item.analysis_kind)"
                    >
                      查看分析<Icon name="arrow" :size="15" />
                    </button>
                    <div
                      v-if="!readonly && item.analysis_kind !== 'monitor'"
                      class="history-actions"
                    >
                      <button
                        class="text-button"
                        :disabled="
                          (!item.raw_available && !item.removal_pending) ||
                          item.removal_mode === 'batch'
                        "
                        @click="openRemoval([item], 'raw')"
                      >
                        <Icon name="eraser" :size="14" />清理原包</button
                      ><button
                        class="text-button danger-text"
                        @click="openRemoval([item], 'batch')"
                      >
                        <Icon name="trash" :size="14" />删除批次
                      </button>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
            <EmptyState
              v-if="!history.items.length"
              class="empty"
              description="还没有已完成的批次，导入抓包文件开始分析。"
            />
          </div>
          <div class="table-footer">
            <span>共 {{ history.total }} 个批次</span>
            <PageControls label="批次" :page="history" :size="historySize"
              @page="run(() => loadHistory($event))" @size="historySize = $event; run(() => loadHistory(0))" />
          </div>
        </section>


</template>
