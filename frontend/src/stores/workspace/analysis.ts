import { computed, reactive, ref, watch } from "vue";
import {
  localInput,
  trafficGrain,
  type AxisRange,
  type TimeRange,
} from "../../analysis-time";
import { request, query, querySignal, type Capture, type Flow, type Page, type TrafficPage } from "../../api/index";
import { usePagination } from "../../composables/usePagination";
import { checkedPage, nextSort, type Sort } from "../../table-query";
import type { WorkspaceContext } from "./context";

export function createAnalysis(ctx: WorkspaceContext) {
  const capture = ref<Capture | null>(null);
  const selectedId = ref("");
  const analysisKind = ref<"capture" | "monitor">("capture");
  const scopeTick = ref(0);
  const rangeRevision = ref(0);
  const windowPreset = ref("300");
  const autoRefresh = ref(true);
  const scopeRefreshState = ref<"idle" | "manual" | "automatic">("idle");
  const scopeError = ref("");
  const chartRange = ref<TimeRange | null>(null);
  const brushing = ref(false);
  const captureLoading = ref(false);
  const flowLoading = ref(false);
  const trafficLoading = ref(false);
  const flows = ref<Page<Flow>>({ items: [], total: 0, limit: 10, offset: 0 });
  const { size: flowSize } = usePagination("flows", 10);
  const flowSort = ref<Sort | null>(null);
  const traffic = ref<TrafficPage | null>(null);
  const unfilteredFlowCount = ref<{ key: string; total: number }>();
  const filters = reactive({ ip: "", port: "", protocol: "", direction: "" });
  const appliedFilters = reactive({ ip: "", port: "", protocol: "", direction: "" });
  const range = reactive({ start: "", end: "" });
  const appliedRange = reactive({ start: "", end: "" });
  const trafficDirection = ref("");
  const metric = ref<"bytes" | "packets">("bytes");
  const trafficGrainOverride = ref<number | null>(null);

  let loadedFlowRange = "";
  let loadedFlowTick = -1;

  const analysisRoot = (id = selectedId.value) =>
    analysisKind.value === "monitor" ? `/analysis/monitors/${id}` : `/captures/${id}`;
  const monitorQueryBase = computed(() =>
    analysisKind.value === "monitor" ? analysisRoot() : undefined,
  );
  const analysisRange = computed(() => ({ ...appliedRange }));
  const fixedHistory = computed(() => windowPreset.value === "custom");
  const chartSelection = computed<AxisRange | null>(() =>
    appliedRange.start && appliedRange.end
      ? { start: Date.parse(appliedRange.start), end: Date.parse(appliedRange.end) }
      : null,
  );
  const activeFilters = computed(
    () => Object.values(appliedFilters).filter(Boolean).length,
  );
  const duration = computed(() =>
    capture.value?.start_time && capture.value.end_time
      ? Math.max(
          0,
          (Date.parse(capture.value.end_time) - Date.parse(capture.value.start_time)) / 1000,
        ).toFixed(2)
      : "0.00",
  );
  const peak = computed(
    () =>
      traffic.value?.items.reduce(
        (max, item) => Math.max(max, item.byte_count ?? 0),
        0,
      ) || 0,
  );
  const visiblePackets = computed(
    () =>
      traffic.value?.items.reduce(
        (sum, item) => sum + (item.packet_count ?? 0),
        0,
      ) || 0,
  );
  const timeParams = () => ({ start: appliedRange.start, end: appliedRange.end });
  const rangeKey = () =>
    JSON.stringify([ctx.sourceNodeId.value, selectedId.value, appliedRange.start, appliedRange.end]);
  const shownFlowCount = computed(() =>
    capture.value?.flow_count ??
    (unfilteredFlowCount.value?.key === rangeKey() ? unfilteredFlowCount.value.total : null),
  );
  const trafficInterval = computed(() => traffic.value?.interval_seconds || 1);

  function updateWindow() {
    if (analysisKind.value === "monitor" && windowPreset.value !== "custom") {
      const end = Math.floor(Date.now() / 1000) * 1000;
      Object.assign(appliedRange, {
        start: new Date(end - Number(windowPreset.value) * 1000).toISOString(),
        end: new Date(end).toISOString(),
      });
    }
  }

  function monitorSummary(id = selectedId.value) {
    return analysisRoot(id) + query({ ...timeParams(), light: "true" });
  }

  async function refreshScope(
    reason: "manual" | "automatic" | "window" | "selection" = "manual",
  ) {
    const automatic = reason === "automatic";
    const resetPage = reason === "window" || reason === "selection";
    if (analysisKind.value !== "monitor" || !selectedId.value || captureLoading.value) return;
    if (
      automatic &&
      (scopeRefreshState.value !== "idle" || fixedHistory.value || brushing.value ||
        flowLoading.value || trafficLoading.value)
    ) return;
    ctx.scopeController?.abort();
    ctx.scopeController = new AbortController();
    const { signal } = ctx.scopeController;
    const generation = ++ctx.scopeRequest;
    scopeRefreshState.value = automatic ? "automatic" : "manual";
    const id = selectedId.value;
    const node = ctx.sourceNodeId.value;
    const current = () =>
      !signal.aborted && generation === ctx.scopeRequest && id === selectedId.value &&
      node === ctx.sourceNodeId.value && ctx.view.value === "analysis";
    try {
      if (automatic && capture.value?.data_version !== undefined) {
        const version = await request<{ data_version: number; status: string }>(
          ctx.scoped(`/monitor/jobs/${id}?light=true`, node),
          { signal: querySignal(signal) },
        );
        if (!current()) return;
        if (version.data_version === ctx.scopeDataVersion) {
          scopeError.value = "";
          return;
        }
      }
      updateWindow();
      if (resetPage) rangeRevision.value++;
      else scopeTick.value++;
      const work = [
        request<Capture>(ctx.scoped(monitorSummary(id), node), { signal: querySignal(signal) }).then(
          (result) => {
            if (current()) {
              capture.value = result;
              ctx.scopeDataVersion = result.data_version;
            }
          },
        ),
      ];
      if (ctx.analysisTab.value === "overview")
        work.push(loadFlows(resetPage ? 0 : flows.value.offset, automatic));
      if (reason !== "selection")
        work.push(loadTraffic(resetPage ? 0 : traffic.value?.offset || 0, automatic));
      const results = await Promise.allSettled(work);
      const failure = results.find((result) => result.status === "rejected");
      if (current()) scopeError.value = failure?.status === "rejected" ? ctx.message(failure.reason) : "";
    } catch (reason) {
      if (current()) scopeError.value = ctx.message(reason);
    } finally {
      if (generation === ctx.scopeRequest) scopeRefreshState.value = "idle";
    }
  }

  async function openMonitor(id: string) {
    await selectCapture(id, ctx.monitorNodeId.value, "monitor");
  }

  async function loadFlows(offset = 0, automatic = false) {
    const id = selectedId.value;
    const version = ++ctx.flowVersion;
    const nodeId = ctx.sourceNodeId.value;
    if (!id) return;
    ctx.flowController?.abort();
    ctx.flowController = new AbortController();
    const { signal } = ctx.flowController;
    const key = rangeKey();
    const tick = scopeTick.value;
    const filter = { ...appliedFilters };
    if (!automatic) flowLoading.value = true;
    try {
      const sort = flowSort.value;
      const time = timeParams();
      const side = appliedFilters.ip === ctx.ipDrill.value ? ctx.ipDrillSide.value : "any";
      const windowed = analysisKind.value === "capture" && !!(time.start || time.end || side !== "any");
      const data = await checkedPage(
        (pageOffset) =>
          request<Page<Flow>>(
            ctx.scoped(
              `${analysisRoot(id)}/flows${query({
                ...filter,
                ...time,
                ip_side: side === "any" ? "" : side,
                windowed: windowed ? "true" : "",
                limit: flowSize.value,
                offset: pageOffset,
                ...sort,
              })}`,
              nodeId,
            ),
            { signal: querySignal(signal) },
          ),
        offset,
        sort,
      );
      if (
        id === selectedId.value &&
        nodeId === ctx.sourceNodeId.value &&
        version === ctx.flowVersion &&
        !signal.aborted
      ) {
        if (windowed && data.count_scope !== "window") {
          flows.value = { items: [], total: 0, limit: flowSize.value, offset: 0 };
          throw new Error("节点版本未提供选区会话计数，请更新 Agent。");
        }
        flows.value = data;
        loadedFlowRange = key;
        loadedFlowTick = tick;
        if (analysisKind.value === "monitor" && !Object.values(filter).some(Boolean))
          unfilteredFlowCount.value = { key, total: data.total };
      }
    } catch (reason) {
      if (!signal.aborted) throw reason;
    } finally {
      if (version === ctx.flowVersion) flowLoading.value = false;
    }
  }

  async function loadTraffic(offset = 0, automatic = false) {
    const id = selectedId.value;
    const version = ++ctx.trafficVersion;
    const nodeId = ctx.sourceNodeId.value;
    if (!id) return;
    ctx.trafficController?.abort();
    ctx.trafficController = new AbortController();
    const { signal } = ctx.trafficController;
    const time =
      chartRange.value || (analysisKind.value === "monitor" ? timeParams() : undefined);
    const resolutions = capture.value?.traffic_resolutions;
    if (analysisKind.value !== "monitor" && resolutions?.length === 0) return;
    const requestedGrain =
      trafficGrainOverride.value ?? (time ? trafficGrain(time) : resolutions?.[0] || 1);
    const grain =
      analysisKind.value !== "monitor" && resolutions?.length
        ? resolutions.find((resolution) => resolution >= requestedGrain) ??
          resolutions.at(-1) ?? requestedGrain
        : requestedGrain;
    if (traffic.value?.interval_seconds !== grain) offset = 0;
    if (!automatic) trafficLoading.value = true;
    try {
      const data = await request<TrafficPage>(
        ctx.scoped(
          `${analysisRoot(id)}/traffic${query({
            ...time,
            direction: trafficDirection.value,
            limit: 3600,
            offset,
            interval_seconds: grain,
          })}`,
          nodeId,
        ),
        { signal: querySignal(signal) },
      );
      if (
        id === selectedId.value &&
        nodeId === ctx.sourceNodeId.value &&
        version === ctx.trafficVersion &&
        !signal.aborted
      )
        traffic.value = { ...data, interval_seconds: data.interval_seconds ?? grain };
    } catch (reason) {
      if (!signal.aborted) throw reason;
    } finally {
      if (version === ctx.trafficVersion) trafficLoading.value = false;
    }
  }

  watch([ctx.view, ctx.analysisTab], ([section, tab]) => {
    if (section !== "analysis") {
      ctx.cancelAnalysis();
      return;
    }
    if (tab !== "overview") {
      ctx.flowController?.abort();
      return;
    }
    if (
      capture.value && !captureLoading.value && !flowLoading.value &&
      (loadedFlowRange !== rangeKey() || loadedFlowTick !== scopeTick.value) &&
      (analysisKind.value === "monitor" || capture.value.metadata_available !== false)
    )
      void ctx.run(() => loadFlows(flows.value.offset, true));
  });

  async function selectCapture(
    id: string,
    nodeId = ctx.sourceNodeId.value,
    kind?: "capture" | "monitor",
  ) {
    if (ctx.disposed) return;
    const version = ++ctx.summaryVersion;
    ctx.cancelAnalysis();
    ctx.scopeRequest++;
    scopeRefreshState.value = "idle";
    ctx.scopeController = new AbortController();
    const { signal } = ctx.scopeController;
    ctx.scopeDataVersion = undefined;
    scopeError.value = "";
    ctx.loading.value = false;
    ctx.sourceNodeId.value = nodeId;
    selectedId.value = id;
    analysisKind.value =
      kind ||
      ctx.history.value.items.find((item: any) => item.capture_id === id)?.analysis_kind ||
      "capture";
    ctx.analysisTab.value = "overview";
    ctx.ipOpened.value = false;
    ctx.ipDrill.value = "";
    ctx.ipDrillSide.value = "any";
    ctx.eventDrill.value = null;
    ctx.addressEditor.value = null;
    ctx.packetFlowId.value = null;
    ctx.view.value = "analysis";
    capture.value = null;
    traffic.value = null;
    chartRange.value = null;
    loadedFlowRange = "";
    unfilteredFlowCount.value = undefined;
    trafficGrainOverride.value = null;
    brushing.value = false;
    flowSort.value = null;
    flows.value = { items: [], total: 0, limit: 10, offset: 0 };
    Object.assign(filters, { ip: "", port: "", protocol: "", direction: "" });
    Object.assign(appliedFilters, filters);
    Object.assign(range, { start: "", end: "" });
    Object.assign(appliedRange, range);
    if (analysisKind.value === "monitor") {
      windowPreset.value = "300";
      updateWindow();
    }
    trafficDirection.value = "";
    captureLoading.value = true;
    await ctx.run(async () => {
      const monitor = analysisKind.value === "monitor";
      const windowQueries = monitor ? Promise.allSettled([loadFlows(), loadTraffic()]) : null;
      try {
        const data = await request<Capture>(
          ctx.scoped(monitor ? monitorSummary(id) : analysisRoot(id), nodeId),
          { signal: querySignal(signal) },
        );
        if (signal.aborted || version !== ctx.summaryVersion) return;
        capture.value = data;
        captureLoading.value = false;
        if (monitor) {
          ctx.scopeDataVersion = data.data_version;
          const failure = (await windowQueries)?.find((result) => result.status === "rejected");
          if (failure?.status === "rejected") throw failure.reason;
        } else {
          await Promise.all([
            data.metadata_available === false ? Promise.resolve() : loadFlows(),
            data.traffic_resolutions?.length === 0 ? Promise.resolve() : loadTraffic(),
          ]);
        }
      } catch (reason) {
        if (!signal.aborted && version === ctx.summaryVersion) throw reason;
      } finally {
        if (version === ctx.summaryVersion) captureLoading.value = false;
      }
    });
  }

  async function applyFilters() {
    if (filters.port && (!/^\d+$/.test(filters.port) || Number(filters.port) > 65535)) {
      ctx.error.value = "端口请输入 0–65535 之间的整数";
      return;
    }
    Object.assign(appliedFilters, filters, { ip: filters.ip.trim() });
    await ctx.run(() => loadFlows());
  }

  async function resetFilters() {
    Object.assign(filters, { ip: "", port: "", protocol: "", direction: "" });
    await applyFilters();
  }

  async function applyRange(reset = false) {
    if (reset && analysisKind.value === "monitor") {
      await resumeLive();
      return;
    }
    if (reset) {
      Object.assign(range, { start: "", end: "" });
      chartRange.value = null;
    }
    if (range.start && range.end && Date.parse(range.start) >= Date.parse(range.end)) {
      ctx.error.value = "开始时间必须早于结束时间";
      return;
    }
    await commitSelection({
      start: range.start ? new Date(range.start).toISOString() : "",
      end: range.end ? new Date(range.end).toISOString() : "",
    });
  }

  async function commitSelection(selection: TimeRange) {
    if (selection.start === appliedRange.start && selection.end === appliedRange.end) return;
    if (analysisKind.value === "monitor") {
      pinViewport();
      windowPreset.value = "custom";
    }
    Object.assign(appliedRange, selection);
    if (analysisKind.value !== "monitor") rangeRevision.value++;
    await ctx.run(() =>
      analysisKind.value === "monitor"
        ? refreshScope("selection")
        : ctx.analysisTab.value === "overview" ? loadFlows() : Promise.resolve(),
    );
  }

  function selectTimeline(selection: AxisRange) {
    const selected = {
      start: new Date(selection.start).toISOString(),
      end: new Date(selection.end).toISOString(),
    };
    Object.assign(range, { start: localInput(selected.start), end: localInput(selected.end) });
    void commitSelection(selected);
  }

  function pinViewport() {
    chartRange.value ||= { ...appliedRange };
  }

  function interactTimeline(active: boolean) {
    brushing.value = active;
    if (active && scopeRefreshState.value === "automatic") {
      ctx.cancelAnalysis();
      ctx.scopeRequest++;
      scopeRefreshState.value = "idle";
    }
  }

  async function changePreset() {
    if (fixedHistory.value) {
      pinViewport();
      Object.assign(range, {
        start: localInput(appliedRange.start),
        end: localInput(appliedRange.end),
      });
      return;
    }
    chartRange.value = null;
    await refreshScope("window");
  }

  async function resumeLive() {
    windowPreset.value = "300";
    autoRefresh.value = true;
    await changePreset();
  }

  async function sortFlows(key?: string) {
    const previous = flowSort.value;
    flowSort.value = key ? nextSort(previous, key) : null;
    try {
      await loadFlows();
    } catch (reason) {
      flowSort.value = previous;
      ctx.error.value = ctx.message(reason);
    }
  }

  return {
    capture,
    selectedId,
    analysisKind,
    scopeTick,
    rangeRevision,
    windowPreset,
    autoRefresh,
    scopeRefreshState,
    scopeError,
    fixedHistory,
    chartRange,
    brushing,
    chartSelection,
    analysisRoot,
    monitorQueryBase,
    analysisRange,
    updateWindow,
    monitorSummary,
    refreshScope,
    openMonitor,
    captureLoading,
    flowLoading,
    trafficLoading,
    flows,
    flowSize,
    flowSort,
    traffic,
    unfilteredFlowCount,
    filters,
    appliedFilters,
    range,
    appliedRange,
    trafficDirection,
    metric,
    activeFilters,
    duration,
    peak,
    visiblePackets,
    timeParams,
    rangeKey,
    shownFlowCount,
    loadFlows,
    trafficGrainOverride,
    trafficInterval,
    loadTraffic,
    selectCapture,
    applyFilters,
    resetFilters,
    applyRange,
    commitSelection,
    selectTimeline,
    pinViewport,
    interactTimeline,
    changePreset,
    resumeLive,
    sortFlows,
    loadedFlowRange: "",
    loadedFlowTick: -1,
  };
}
