import { computed, ref, watch } from "vue";
import { fetchHistoryPage } from "../../api/captures";
import { query, request, type HistoryCapture, type Page } from "../../api/index";
import { usePagination } from "../../composables/usePagination";
import { checkedPage, nextSort, type Sort } from "../../table-query";
import { captureSelectionLimit, exportArchive, type BatchResult } from "../../batch-files";
import type { WorkspaceContext } from "./context";

export function createHistory(ctx: WorkspaceContext) {
  const recentCaptures = ref<HistoryCapture[]>([]);
  const removalTarget = ref<{
    captures: HistoryCapture[];
    nodeId: string;
    source: string;
    mode: "raw" | "batch";
    batch: boolean;
  } | null>(null);
  const removalNotice = ref("");
  const historySelection = ref(new Map<string, HistoryCapture>());
  const historyReport = ref<BatchResult[]>([]);
  const historySelectionError = ref("");
  const historyExportBusy = ref(false);
  let historySelectionVersion = 0;

  const history = ref<Page<HistoryCapture>>({
    items: [],
    total: 0,
    limit: 10,
    offset: 0,
  });
  const { size: historySize } = usePagination("history", 10);
  const historySort = ref<Sort | null>(null);

  watch(
    () => ctx.sourceNodeId.value,
    () => {
      historySelectionVersion++;
      historySelection.value.clear();
      historyReport.value = [];
      historySelectionError.value = "";
      historyExportBusy.value = false;
      removalNotice.value = "";
      removalTarget.value = null;
    },
    { flush: "sync" },
  );

  const selectableHistory = computed(() =>
    history.value.items.filter((item) => item.analysis_kind !== "monitor"),
  );
  const historyPageSelected = computed(() =>
    selectableHistory.value.filter((item) => historySelection.value.has(item.capture_id)).length,
  );
  const fullHistoryPage = computed(() =>
    !!selectableHistory.value.length &&
    historyPageSelected.value === selectableHistory.value.length,
  );

  function selectHistory(items: HistoryCapture[], checked: boolean) {
    historySelectionError.value = "";
    if (
      checked &&
      new Set([...historySelection.value.keys(), ...items.map((item) => item.capture_id)])
        .size > captureSelectionLimit
    ) {
      historySelectionError.value = `最多选择 ${captureSelectionLimit} 个批次。可减少每页行数或取消部分选择。`;
      return false;
    }
    for (const item of items) {
      if (checked) historySelection.value.set(item.capture_id, item);
      else historySelection.value.delete(item.capture_id);
    }
    return true;
  }

  function checkHistory(event: Event, items: HistoryCapture[]) {
    const input = event.target as HTMLInputElement;
    if (!selectHistory(items, input.checked)) input.checked = false;
  }

  async function exportHistory() {
    if (!historySelection.value.size || historyExportBusy.value) return;
    const version = historySelectionVersion;
    const labels = new Map(historySelection.value);
    historyExportBusy.value = true;
    historySelectionError.value = "";
    historyReport.value = [];
    removalNotice.value = "";
    try {
      const items = await exportArchive(
        ctx.scoped("/captures/export"),
        { capture_ids: [...labels.keys()] },
        "captures.zip",
      );
      if (version === historySelectionVersion)
        historyReport.value = items.map((item) => ({
          ...item,
          filename: item.filename || labels.get(item.capture_id)?.filename,
        }));
    } catch (reason) {
      if (version === historySelectionVersion)
        historySelectionError.value = ctx.message(reason);
    } finally {
      if (version === historySelectionVersion) historyExportBusy.value = false;
    }
  }

  function openRemoval(
    items: HistoryCapture[],
    mode: "raw" | "batch",
    batch = false,
  ) {
    if (!items.length) return;
    removalTarget.value = {
      captures: items,
      nodeId: ctx.sourceNodeId.value,
      source: ctx.sourceName.value,
      mode,
      batch,
    };
  }

  async function afterRemoval(mode: "raw" | "batch", results?: BatchResult[]) {
    const target = removalTarget.value;
    removalTarget.value = null;
    if (!target || target.nodeId !== ctx.sourceNodeId.value) return;
    const captures = new Map(
      target.captures.map((capture) => [capture.capture_id, capture]),
    );
    const completed =
      results
        ?.filter((item) => item.status === "completed")
        .map((item) => item.capture_id) ?? [...captures.keys()];
    if (results) {
      removalNotice.value = "";
      historyReport.value = results.map((item) => ({
        ...item,
        filename: captures.get(item.capture_id)?.filename,
      }));
      for (const item of results)
        if (item.status !== "failed") historySelection.value.delete(item.capture_id);
    } else {
      historyReport.value = [];
      for (const id of completed) historySelection.value.delete(id);
      removalNotice.value = `${target.source} · ${target.captures[0]?.filename} ${
        mode === "raw"
          ? "原包和包索引已清理，汇总与告警已保留"
          : "批次及其告警已删除"
      }`;
    }
    if (completed.includes(ctx.selectedId.value)) {
      ctx.summaryVersion++;
      ctx.capture.value = null;
      ctx.selectedId.value = "";
    }
    await ctx.run(async () => {
      await loadHistory();
      if (!ctx.history.value.offset && !historySort.value) return;
      const latest = await request<Page<HistoryCapture>>(
        ctx.scoped("/captures?limit=4&include_monitors=true", target.nodeId),
      );
      if (target.nodeId === ctx.sourceNodeId.value) recentCaptures.value = latest.items;
    });
  }

  async function loadHistory(offset = history.value.offset) {
    const version = ++ctx.historyVersion;
    const nodeId = ctx.sourceNodeId.value;
    const sort = historySort.value;
    const data = await checkedPage(
      (pageOffset) =>
        fetchHistoryPage(
          ctx.scoped(
            `/captures${query({
              limit: historySize.value,
              offset: pageOffset,
              include_monitors: "true",
              ...sort,
            })}`,
            nodeId,
          ),
        ),
      offset,
      sort,
    );
    if (version !== ctx.historyVersion || nodeId !== ctx.sourceNodeId.value) return;
    history.value = data;
    if (offset === 0 && !sort) recentCaptures.value = history.value.items.slice(0, 4);
  }

  async function sortHistory(key?: string) {
    const previous = historySort.value;
    historySort.value = key ? nextSort(previous, key) : null;
    try {
      await loadHistory(0);
    } catch (reason) {
      historySort.value = previous;
      ctx.error.value = ctx.message(reason);
    }
  }

  return {
    recentCaptures,
    removalTarget,
    removalNotice,
    historySelection,
    historyReport,
    historySelectionError,
    historyExportBusy,
    historySelectionVersion,
    openRemoval,
    afterRemoval,
    history,
    selectableHistory,
    historyPageSelected,
    fullHistoryPage,
    selectHistory,
    checkHistory,
    exportHistory,
    historySize,
    historySort,
    loadHistory,
    sortHistory,
  };
}
