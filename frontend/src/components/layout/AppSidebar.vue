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
const appVersion = __MONITOR_VERSION__;
</script>

<template>
<aside class="sidebar">
      <a class="brand" href="#" @click.prevent="openAnalysis"
        ><span class="brand-mark"><Icon name="pulse" :size="25" /></span
        ><span>流量观测台<small>NETWORK OBSERVATORY</small></span></a
      >
      <div class="workspace-label">工作空间 <span>本地</span></div>
      <nav class="primary-nav" aria-label="主导航">
        <button
          aria-label="流量分析"
          :class="{ active: view === 'analysis' }"
          @click="navigate('analysis')"
        >
          <Icon name="dashboard" />流量分析<Icon
            class="nav-arrow"
            name="chevron"
            :size="15"
          />
        </button>
        <button
          aria-label="历史批次"
          :class="{ active: view === 'history' }"
          @click="navigate('history')"
        >
          <Icon name="history" />历史批次<span class="nav-count">{{
            history.total
          }}</span>
        </button>
        <button
          aria-label="导入任务"
          :class="{ active: view === 'tasks' }"
          @click="navigate('tasks')"
        >
          <Icon name="tasks" />导入任务<span
            v-if="pending"
            class="status-dot"
          />
        </button>
        <button
          aria-label="节点管理"
          :class="{ active: view === 'nodes' }"
          @click="navigate('nodes')"
        >
          <Icon name="network" />节点管理
        </button>
        <button
          aria-label="告警规则"
          :class="{ active: view === 'rules' }"
          @click="navigate('rules')"
        >
          <Icon name="filter" />告警规则
        </button>
        <button
          aria-label="持续监控"
          :class="{ active: view === 'monitor' }"
          @click="openContinuous"
        >
          <Icon name="pulse" />持续监控
        </button>
        <button
          aria-label="存储策略"
          :class="{ active: view === 'storage' }"
          @click="navigate('storage')"
        >
          <Icon name="tasks" />存储策略
        </button>
      </nav>
      <div class="sidebar-section">
        <span>{{ sourceNodeId ? "最近采集" : "最近导入" }}</span><button
          class="icon-button"
          aria-label="刷新历史"
          @click="run(() => loadHistory(0))"
        >
          <Icon name="refresh" :size="14" />
        </button>
      </div>
      <div class="recent-list">
        <button
          v-for="item in recentCaptures"
          :key="item.capture_id"
          class="recent-item"
          :class="{ selected: selectedId === item.capture_id }"
          @click="selectCapture(item.capture_id, sourceNodeId, item.analysis_kind)"
        >
          <Icon name="file" :size="17" /><span
            ><strong :title="item.filename">{{ item.filename }}</strong
            ><small>{{ date(item.created_at) }}</small></span
          >
        </button>
        <p v-if="!recentCaptures.length" class="sidebar-empty">
          导入后，在这里快速访问
        </p>
      </div>
      <div class="sidebar-bottom">
        <div class="local-node">
          <span class="node-icon"><Icon name="network" :size="20" /></span
          ><span
            >本地分析节点<small
              ><i
                class="status-dot"
                :class="{ offline: !health?.analysis_ready }"
              />{{
                health?.analysis_ready ? "解析服务就绪" : "解析服务未就绪"
              }}</small
            ></span
          >
        </div>
        <div class="version">网络观测工作空间 <span>v{{ appVersion }}</span></div>
      </div>
    </aside>
</template>
