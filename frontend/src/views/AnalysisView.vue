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
import type { Direction } from "@/types";
import LoadingState from "@/components/states/LoadingState.vue";
import EmptyState from "@/components/ui/empty/EmptyState.vue";
import CaptureAlerts from "@/components/analysis/CaptureAlerts.vue";
import { defineAsyncComponent } from "vue";
const CaptureInsights = defineAsyncComponent(() => import("@/components/analysis/CaptureInsights.vue"));
import CoverageBanner from "@/components/capture/CoverageBanner.vue";
import DetectionEvents from "@/components/analysis/DetectionEvents.vue";
import GeoIpProvenance from "@/components/analysis/GeoIpProvenance.vue";
import Icon from "@/components/common/AppIcon.vue";
import IpExplorer from "@/components/analysis/IpExplorer.vue";
import IpLabel from "@/components/analysis/IpLabel.vue";
import PacketExplorer from "@/components/packets/PacketExplorer.vue";
import PageControls from "@/components/common/PageControls.vue";
import ParticipationNote from "@/components/analysis/ParticipationNote.vue";
import SortHeader from "@/components/common/SortHeader.vue";
import TrafficChart from "@/components/analysis/TrafficChart.vue";
</script>

<template>
          <LoadingState v-if="loading || captureLoading" label="正在加载分析结果…" />
          <div v-else-if="!capture" class="panel welcome-panel">
            <div class="welcome-icon"><Icon name="pulse" :size="36" /></div>
            <span class="eyebrow">YOUR NETWORK, IN FOCUS</span>
            <h2>
              {{
                sourceNodeId ? "该节点暂无已完成的采集" : "让网络流量变得清晰"
              }}
            </h2>
            <p>
              <template v-if="sourceNodeId"
                >在节点管理中创建采集任务。完成后即可在这里查看流、曲线和数据包。</template
              >
              <template v-else
                >导入一份 PCAP / PCAPNG 文件，查看双向会话与秒级流量。<br />分析记录自动保存，下次打开即可继续。</template
              >
            </p>
            <button
              class="button primary"
              :disabled="!sourceNodeId && !health?.analysis_ready"
              @click="sourceNodeId ? (view = 'nodes') : openUpload()"
            >
              <Icon :name="sourceNodeId ? 'network' : 'upload'" :size="18" />{{
                sourceNodeId ? "前往节点管理" : "导入第一份抓包文件"
              }}</button
            ><small>支持 IPv4 / IPv6 · TCP / UDP</small>
          </div>
          <template v-else>
            <section class="capture-bar" aria-label="当前批次">
              <span class="file-icon"><Icon name="file" :size="22" /></span>
              <div class="capture-name">
                <strong :title="capture.filename">{{
                  capture.filename
                }}</strong><span
                  >{{ capture.source_label || "手动导入" }}<b>·</b
                  >{{ date(capture.start_time) }} —
                  {{ date(capture.end_time, true) }}</span
                >
              </div>
              <span class="badge green"
                ><i class="status-dot" />{{
                  analysisKind === "monitor"
                    ? monitorStates[capture.monitor_status || "completed"]
                    : "已完成"
                }}</span
              ><button
                class="text-button change-capture"
                @click="view = 'history'"
              >
                切换批次<Icon name="down" :size="14" />
              </button>
            </section>
            <div v-if="analysisKind === 'monitor'" class="scope-window panel">
              <label
                >分析时间范围<select
                  v-model="windowPreset"
                  aria-label="分析时间范围"
                  @change="changePreset"
                >
                  <option value="300">最近 5 分钟</option>
                  <option value="3600">最近 1 小时</option>
                  <option value="86400">最近 24 小时</option>
                  <option value="604800">最近 7 天</option>
                  <option value="custom">自定义时间范围</option>
                </select></label
              ><label
                ><input
                  v-model="autoRefresh"
                  type="checkbox"
                  aria-label="自动刷新分析"
                  :disabled="fixedHistory"
                />{{ fixedHistory ? "固定历史窗口" : "每 2 秒检查更新" }}</label
              ><button class="button small" @click="refreshScope()">
                刷新分析
              </button>
              <button v-if="fixedHistory" class="button primary small" @click="resumeLive">回到实时</button>
              <span v-if="scopeRefreshState === 'manual'" role="status">正在查询…</span>
              <span v-if="scopeError" class="notice error" role="alert">{{ scopeError }}</span>
              <template v-if="windowPreset === 'custom'">
                <label
                  >开始<input
                    v-model="range.start"
                    type="datetime-local"
                    step="0.001"
                    aria-label="工作区开始时间"
                /></label>
                <label
                  >结束（不含）<input
                    v-model="range.end"
                    type="datetime-local"
                    step="0.001"
                    aria-label="工作区结束时间（不含）"
                /></label>
                <button class="button primary small" @click="applyRange()">
                  应用工作区时间
                </button>
              </template>
            </div>
            <CoverageBanner
              v-if="capture.coverage"
              :coverage="capture.coverage"
              :detail-path="analysisKind === 'monitor' ? scoped(analysisRoot() + '/coverage' + query(timeParams())) : undefined"
            />
            <section class="metrics" aria-label="批次摘要">
              <article class="metric-card">
                <div class="metric-title">
                  数据包总数<span class="metric-icon"
                    ><Icon name="network" :size="18"
                  /></span>
                </div>
                <div class="metric-value">
                  {{
                    capture.coverage?.totals_available === false
                      ? "不可用"
                      : number(capture.total_packet_count)
                  }}<small>包</small>
                </div>
                <div class="metric-foot">
                  <span class="tiny-dot" />{{
                    capture.analysis_statistics_available === false
                      ? "不可用"
                      : number(capture.analyzed_packet_count)
                  }}
                  {{ capture.offline_analysis ? "包含可识别的 TCP／UDP 端点" : "包纳入流统计" }}
                </div>
              </article>
              <article class="metric-card">
                <div class="metric-title">
                  原始帧总流量<span class="metric-icon"
                    ><Icon name="pulse" :size="18"
                  /></span>
                </div>
                <div class="metric-value">
                  {{
                    capture.coverage?.totals_available === false
                      ? "不可用"
                      : bytes(capture.total_byte_count).split(" ")[0]
                  }}<small>{{
                    capture.coverage?.totals_available === false
                      ? ""
                      : bytes(capture.total_byte_count).split(" ")[1]
                  }}</small>
                </div>
                <div class="metric-foot">按抓包记录中的原始帧长统计</div>
              </article>
              <article class="metric-card">
                <div class="metric-title">
                  双向会话<span class="metric-icon"
                    ><Icon name="dashboard" :size="18"
                  /></span>
                </div>
                <div class="metric-value">
                  {{
                    (!capture.metadata_available && capture.offline_analysis) ? "不可用" : shownFlowCount == null ? "—" : capture.analysis_statistics_available === false
                      ? "仅保留 " + number(shownFlowCount)
                      : number(shownFlowCount)
                  }}<small v-if="shownFlowCount != null && (capture.metadata_available || !capture.offline_analysis)">组</small>
                </div>
                <div class="metric-foot">
                  {{
                    analysisKind === "monitor"
                      ? "跨分段按双向五元组聚合"
                      : "按批次内双向五元组聚合"
                  }}
                </div>
              </article>
              <article class="metric-card">
                <div class="metric-title">
                  采集持续时间<span class="metric-icon"
                    ><Icon name="clock" :size="18"
                  /></span>
                </div>
                <div class="metric-value">{{ duration }}<small>秒</small></div>
                <div class="metric-foot">
                  {{
                    analysisKind === "monitor"
                      ? "已解析采集文件覆盖的时间跨度"
                      : "首包至末包的时间跨度"
                  }}
                </div>
              </article>
            </section>
            <div v-if="capture.offline_analysis?.published" class="notice" aria-label="分析完整度">
              <strong>{{ offlineLevel[capture.offline_analysis.published] }}</strong>
              <span v-if="capture.offline_analysis.reason"> · {{ offlineReason(capture.offline_analysis.reason) }}</span>
              <div>
                原包 {{ capture.offline_analysis.retained?.raw || "不可用" }} ·
                逐包索引 {{ capture.offline_analysis.retained?.packets ? "可用" : "不可用" }} ·
                会话明细 {{ capture.offline_analysis.retained?.flows ? "可用" : "不可用" }} ·
                曲线粒度 {{ capture.traffic_resolutions?.length ? capture.traffic_resolutions.join("／") + " 秒" : "不可用" }}
              </div>
              <div v-if="!capture.offline_analysis.retained?.packets">
                聚合统计按原始帧统计。逐包筛选不可用，异常检测依据独立留存的特征评估。
              </div>
              <div v-if="capture.offline_analysis.thresholds === 'unavailable'">当前批次的速率阈值未评估。</div>
            </div>
            <div class="capture-context">
              <Icon name="info" :size="15" /><span
                >本机 IP：<strong>{{
                  [...capture.local_ips, ...(capture.local_networks || [])].join("、") || localIpReason(capture.local_ip_status?.reason) || "未指定，方向记为未知"
                }}</strong
                ><span class="context-divider">|</span>未纳入统计：{{
                  capture.analysis_statistics_available === false
                    ? "不可用"
                    : number(capture.skipped_packet_count)
                }}
                包<template v-if="unknownDirection(capture.direction_statistics)">
                  <span class="context-divider">|</span>{{ unknownDirection(capture.direction_statistics) }}
                </template><span v-if="!capture.raw_available" class="context-divider"
                  >|</span
                ><span v-if="!capture.raw_available"
                  >原始文件已清理，汇总结果保留</span
                ></span
              >
            </div>

            <p class="capture-context">
              原包层：{{
                capture.raw_available
                  ? capture.raw_layer === "mixed"
                    ? "按分段保留"
                    : capture.raw_layer || "L0"
                  : "不可用"
              }}<span v-if="capture.raw_layer === 'L1'">
                · 每包最多保留 {{ capture.raw_snaplen }} B</span
              >。会话按批次双向五元组聚合，可能合并重复连接；TCP Flags
              可在包元数据中查询。工具丢包计数{{
                capture.tool_statistics?.available
                  ? "见下方实测值"
                  : "不可用（未估算）"
              }}。
            </p>
            <p
              v-if="capture.tool_statistics?.available"
              class="capture-context"
            >
              <span
                v-for="(counter, i) in capture.tool_statistics.interfaces"
                :key="i"
                >接口 {{ i }}：接收 {{ counter.received ?? "不可用" }}，接口丢弃
                {{ counter.interface_dropped ?? "不可用" }}，系统丢弃
                {{ counter.os_dropped ?? "不可用" }}。</span
              >
            </p>
            <p
              v-if="capture.metadata_available === false && !capture.offline_analysis"
              class="notice warning"
            >
              逐包元数据与会话记录已回收；仍在保留期的聚合可继续查询。
            </p>
            <div class="analysis-tabs" role="tablist" aria-label="分析视图">
              <button
                role="tab"
                :aria-selected="analysisTab === 'overview'"
                :class="{ active: analysisTab === 'overview' }"
                @click="analysisTab = 'overview'"
              >
                <Icon name="pulse" :size="16" />流量概览
              </button>
              <button
                role="tab"
                :aria-selected="analysisTab === 'packets'"
                :class="{ active: analysisTab === 'packets' }"
                @click="showPackets()"
              >
                <Icon name="file" :size="16" />数据包浏览<span>{{
                  capture.coverage?.totals_available === false
                    ? "不可用"
                    : number(capture.total_packet_count)
                }}</span>
              </button>
              <button
                role="tab"
                :aria-selected="analysisTab === 'insights'"
                :class="{ active: analysisTab === 'insights' }"
                @click="analysisTab = 'insights'"
              >
                <Icon name="chart" :size="16" />协议分布与 Top N
              </button>
              <button
                role="tab"
                :aria-selected="analysisTab === 'ips'"
                :class="{ active: analysisTab === 'ips' }"
                @click="openIps"
              >
                <Icon name="network" :size="16" />IP 维度
              </button>
              <button
                role="tab"
                :aria-selected="analysisTab === 'alerts'"
                :class="{ active: analysisTab === 'alerts' }"
                @click="analysisTab = 'alerts'"
              >
                <Icon name="filter" :size="16" />阈值告警<span>{{
                  capture.offline_analysis?.thresholds === "unavailable" ? "不可评估" : number(capture.alert_count || 0)
                }}</span>
              </button>
              <button role="tab" :aria-selected="analysisTab === 'events'" :class="{ active: analysisTab === 'events' }"
                @click="returnEvents"><Icon name="search" :size="16" />异常事件</button>
            </div>
              <section
                class="panel traffic-panel"
                aria-labelledby="traffic-title"
              >
                <div class="panel-header">
                  <div>
                    <h2 id="traffic-title">
                      流量趋势<span class="label-subtle"
                        >{{ trafficInterval }} 秒粒度</span
                      >
                    </h2>
                    <p>按每个包的实际采集时间统计</p>
                  </div>
                  <div class="chart-controls">
                    <select
                      v-model="trafficGrainOverride"
                      aria-label="历史曲线粒度"
                      @change="run(() => loadTraffic())"
                    >
                      <option :value="null">自动粒度</option>
                      <option :value="1">秒级</option>
                      <option :value="60">分钟级</option>
                      <option :value="3600">小时级</option>
                    </select>
                    <select
                      v-model="trafficDirection"
                      aria-label="曲线包方向"
                      @change="run(() => loadTraffic())"
                    >
                      <option value="">全部包方向</option>
                      <option
                        v-for="(label, key) in directions"
                        :key="key"
                        :value="key"
                      >
                        {{ label }}
                      </option>
                    </select>
                    <div class="segmented" aria-label="曲线计数">
                      <button
                        :class="{ active: metric === 'bytes' }"
                        @click="metric = 'bytes'"
                      >
                        流量</button
                      ><button
                        :class="{ active: metric === 'packets' }"
                        @click="metric = 'packets'"
                      >
                        包数
                      </button>
                    </div>
                  </div>
                </div>
                <form v-if="analysisKind !== 'monitor'" class="time-range" @submit.prevent="applyRange()">
                  <Icon name="clock" :size="15" /><label
                    >开始<input
                      v-model="range.start"
                      type="datetime-local"
                      step="0.001"
                      aria-label="开始时间" /></label
                  ><span>至</span
                  ><label
                    >结束<input
                      v-model="range.end"
                      type="datetime-local"
                      step="0.001"
                      aria-label="结束时间（不含）" /></label
                  ><button class="text-button" type="submit">应用</button
                  ><button
                    class="text-button muted"
                    type="button"
                    @click="applyRange(true)"
                  >
                    全部时间</button
                  ><span class="timezone">{{ timezone }}</span>
                </form>
                <div
                  class="chart-wrap"
                  :class="{ updating: trafficLoading }"
                  :aria-busy="trafficLoading"
                >
                  <TrafficChart
                    :key="sourceNodeId + ':' + analysisKind + ':' + selectedId"
                    :points="traffic?.items || []"
                    :layers="traffic?.retention"
                    :truncated="traffic?.retention_truncated"
                    :metric="metric"
                    :interval-seconds="trafficInterval"
                    :respect-gaps="analysisKind === 'monitor'"
                    :selection="chartSelection"
                    brush
                    @selection="selectTimeline"
                    @interacting="interactTimeline"
                  />
                </div>
                <ParticipationNote :evidence="traffic?.participation" />
                <div class="chart-footer">
                  <span
                    ><i class="legend-dot" />{{
                      trafficDirection
                        ? directions[trafficDirection as Direction]
                        : "全部包方向"
                    }}<b>·</b>当前页 {{ number(visiblePackets) }} 包<b>·</b>峰值
                    {{ bytes(peak) }} /
                    {{
                      trafficInterval === 60
                        ? "min"
                        : trafficInterval === 3600
                          ? "h"
                          : "s"
                    }}</span
                  >
                  <div
                    v-if="traffic && traffic.total > traffic.limit"
                    class="pagination compact"
                  >
                    <button
                      class="icon-button"
                      :disabled="traffic.offset === 0 || trafficLoading"
                      aria-label="上一时段"
                      @click="
                        run(() => loadTraffic(traffic!.offset - traffic!.limit))
                      "
                    >
                      ‹</button
                    ><span
                      >{{ traffic.offset + 1 }}–{{
                        Math.min(traffic.offset + traffic.limit, traffic.total)
                      }}
                      / {{ traffic.total }} 秒</span
                    ><button
                      class="icon-button"
                      :disabled="
                        traffic.offset + traffic.limit >= traffic.total ||
                        trafficLoading
                      "
                      aria-label="下一时段"
                      @click="
                        run(() => loadTraffic(traffic!.offset + traffic!.limit))
                      "
                    >
                      ›
                    </button>
                  </div>
                  <span v-else class="muted">{{
                    analysisKind === "monitor"
                      ? "已确认覆盖的空闲桶补零；待解析、中断及过期区间断开"
                      : "覆盖范围内的空秒补零"
                  }}</span>
                </div>
              </section>

            <p v-if="ipDrill && (analysisTab === 'overview' || analysisTab === 'packets')" class="notice">
              IP {{ ipDrill }}
              <button v-if="eventDrill" class="text-button" @click="returnEvents">返回异常事件</button>
              <button v-else class="text-button" @click="openIps">返回 IP 列表</button>
            </p>
            <IpExplorer v-if="ipOpened" v-show="analysisTab === 'ips'" :key="sourceNodeId + capture.capture_id"
              :root="scoped(analysisRoot())" :scope="analysisRange" :active="analysisTab === 'ips'"
              :tick="scopeTick" :revision="rangeRevision" @drill="drillIp" @edit="addressEditor = $event" />
            <template v-if="analysisTab === 'overview'">
              <ParticipationNote :evidence="flows.participation" :empty="flows.total === 0" />
    <section class="panel flows-panel" aria-labelledby="flows-title">
                <div class="panel-header">
                  <div>
                    <h2 id="flows-title">
                      双向会话<span class="count-pill">{{
                        number(flows.total)
                      }}</span>
                    </h2>
                    <p>方向按 TCP SYN 发起方判定<span v-if="appliedRange.start || appliedRange.end"> · 包数与字节数按选区聚合</span></p>
                  </div>
                  <span class="label-subtle">IPv4 / IPv6 · TCP / UDP</span>
                </div>
                <GeoIpProvenance :datasets="flows.geoip_status" />
                <form class="flow-filters" @submit.prevent="applyFilters">
                  <div class="search-field">
                    <Icon name="search" :size="17" /><input
                      v-model="filters.ip"
                      placeholder="筛选 IP 地址"
                      aria-label="筛选 IP 地址"
                    />
                  </div>
                  <input
                    v-model="filters.port"
                    class="port-input"
                    inputmode="numeric"
                    placeholder="端口"
                    aria-label="筛选端口"
                  /><select v-model="filters.protocol" aria-label="筛选协议">
                    <option value="">全部协议</option>
                    <option>TCP</option>
                    <option>UDP</option></select
                  ><select
                    v-model="filters.direction"
                    aria-label="筛选会话发起方向"
                  >
                    <option value="">全部发起方向</option>
                    <option
                      v-for="(label, key) in directions"
                      :key="key"
                      :value="key"
                    >
                      {{ label }}
                    </option></select
                  ><button
                    class="button small"
                    type="submit"
                    :disabled="flowLoading"
                  >
                    <Icon name="filter" :size="15" />筛选</button
                  ><button
                    v-if="activeFilters"
                    type="button"
                    class="text-button"
                    @click="resetFilters"
                  >
                    重置 {{ activeFilters }}
                  </button>
                  <button v-if="flowSort" type="button" class="text-button" @click="sortFlows()">默认顺序</button>
                </form>
                <div
                  class="table-scroll"
                  :class="{ updating: flowLoading }"
                  :aria-busy="flowLoading"
                >
                  <table class="flow-table">
                    <thead>
                      <tr>
                        <SortHeader :sort="flowSort" :columns="[{ key:'protocol', label:'协议' }]" @sort="sortFlows" />
                        <SortHeader :sort="flowSort" :columns="[{ key:'a_ip', label:'A 地址' }, { key:'a_port', label:'A 端口' }, { key:'b_ip', label:'B 地址' }, { key:'b_port', label:'B 端口' }]" @sort="sortFlows" />
                        <th>会话发起方向</th>
                        <th class="numeric">A → B</th>
                        <th class="numeric">B → A</th>
                        <SortHeader :sort="flowSort" :columns="[{ key:'packet_count', label:'总包数' }, { key:'byte_count', label:'总字节' }]" @sort="sortFlows" />
                        <SortHeader :sort="flowSort" :columns="[{ key:'start_time', label:'首包' }, { key:'end_time', label:'末包' }, { key:'duration', label:'时长' }]" @sort="sortFlows" />
                      </tr>
                    </thead>
                    <tbody>
                      <tr v-for="flow in flows.items" :key="flow.flow_id">
                        <td>
                          <span
                            class="protocol-badge"
                            :class="flow.protocol.toLowerCase()"
                            >{{ flow.protocol }}</span
                          >
                          <button
                            class="flow-packet-link"
                            :aria-label="`查看会话 ${flow.flow_id} 的数据包`"
                            @click="showPackets(flow.flow_id)"
                          >
                            查看包 ›
                          </button>
                        </td>
                        <td class="endpoints">
                          <div>
                            <i>A</i><IpLabel :ip="flow.a_ip" :note="flow.address_notes?.[flow.a_ip]" :geo="flow.address_geo?.[flow.a_ip]"
                              @edit="addressEditor = $event" /><small>:{{ flow.a_port }}</small>
                          </div>
                          <div>
                            <i>B</i><IpLabel :ip="flow.b_ip" :note="flow.address_notes?.[flow.b_ip]" :geo="flow.address_geo?.[flow.b_ip]"
                              @edit="addressEditor = $event" /><small>:{{ flow.b_port }}</small>
                          </div>
                        </td>
                        <td>
                          <span class="direction" :class="flow.direction"
                            ><i />{{ directions[flow.direction] }}</span
                          >
                        </td>
                        <td class="numeric">
                          <strong>{{ number(flow.a_to_b_packets) }} 包</strong
                          ><small>{{ bytes(flow.a_to_b_bytes) }}</small>
                        </td>
                        <td class="numeric">
                          <strong>{{ number(flow.b_to_a_packets) }} 包</strong
                          ><small>{{ bytes(flow.b_to_a_bytes) }}</small>
                        </td>
                        <td class="numeric total-bytes">
                          <div>{{ bytes(flow.byte_count) }}</div>
                          <small>{{ number(flow.packet_count) }} 包</small>
                        </td>
                        <td class="flow-time">
                          <div>{{ date(flow.start_time, true) }}</div>
                          <small>{{ date(flow.end_time, true) }}</small>
                          <small>{{ Math.max(0, Date.parse(flow.end_time) - Date.parse(flow.start_time)) / 1000 }} 秒</small>
                        </td>
                      </tr>
                    </tbody>
                  </table>
                  <EmptyState
                    v-if="!flows.items.length"
                    class="empty"
                    :description="
                      flowLoading
                        ? '正在查询…'
                        : '没有符合条件的双向会话，请调整筛选条件。'
                    "
                  />
                </div>
                <div class="table-footer">
                  <span
                    >共 {{ number(flows.total) }} 组会话<span v-if="flows.total"
                      >，当前 {{ flows.offset + 1 }}–{{
                        Math.min(flows.offset + flows.limit, flows.total)
                      }}</span
                    ></span
                  >
                  <PageControls label="会话" :page="flows" :busy="flowLoading" :size="flowSize"
                    @page="run(() => loadFlows($event))" @size="flowSize = $event; run(() => loadFlows())" />
                </div>
              </section>
              <div class="analysis-note">
                <Icon
                  name="info"
                  :size="14"
                />曲线统计包方向，列表筛选会话发起方向；两者独立计算。未指定本机
                IP、未捕获握手或发起方冲突时，方向为未知。
              </div>
            </template>
            <PacketExplorer
              v-else-if="analysisTab === 'packets'"
              :key="capture.capture_id"
              :capture="capture"
              :flow-id="packetFlowId"
              :scope-ip="ipDrill"
              :scope-ip-side="ipDrillSide"
              :scope-port="eventDrill?.port ?? null"
              :api-prefix="apiPrefix"
              :query-base="monitorQueryBase"
              :scope-range="analysisRange"
              :range-revision="rangeRevision"
              :refresh-tick="scopeTick"
              @edit-ip="addressEditor = $event"
            />
            <CaptureInsights
              v-else-if="analysisTab === 'insights'"
              :key="sourceNodeId + capture.capture_id"
              :capture-id="capture.capture_id"
              :interface-name="capture.interface"
              :index-ready="capture.packet_index_status === 'ready'"
              :api-prefix="apiPrefix"
              :source-name="sourceName"
              :query-base="monitorQueryBase"
              :scope-range="analysisRange"
              :range-revision="rangeRevision"
              :refresh-tick="scopeTick"
            />
            <CaptureAlerts
              v-else-if="analysisTab === 'alerts'"
              :key="sourceNodeId + capture.capture_id"
              :capture-id="capture.capture_id"
              :api-prefix="apiPrefix"
              :query-base="monitorQueryBase"
              :scope-range="analysisRange"
              :range-revision="rangeRevision"
              :refresh-tick="scopeTick"
              @manage-rules="view = 'rules'"
              @evaluated="capture.alert_count = $event"
            />
            <DetectionEvents v-else-if="analysisTab === 'events'" :key="sourceNodeId + capture.capture_id"
              :root="scoped(analysisRoot())" :scope="analysisRange" :tick="scopeTick" :revision="rangeRevision"
              @evidence="showEvidence" @rules="view = 'rules'" />
          </template>
</template>
