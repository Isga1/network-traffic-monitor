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
defineProps<{ authenticated?: boolean }>();
const emit = defineEmits<{ logout: [] }>();
</script>

<template>
<header class="topbar">
        <div class="breadcrumb">
          工作空间<Icon name="chevron" :size="13" /><strong>{{
            view === "analysis" ? "流量分析" : pageTitle
          }}</strong>
        </div>
        <div class="topbar-right">
          <span class="service-status"
            ><i
              class="status-dot"
              :class="{ offline: !health?.analysis_ready }"
            />{{ health?.analysis_ready ? "分析引擎在线" : "服务待检查" }}</span
          ><button
            v-if="authenticated"
            class="text-button"
            @click="emit('logout')"
          >
            退出登录</button
          ><span class="avatar">本</span>
        </div>
      </header>
</template>
