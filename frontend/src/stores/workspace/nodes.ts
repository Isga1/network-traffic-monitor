import { computed, ref, watch } from "vue";
import type { RouteLocationNormalizedLoaded, Router } from "vue-router";
import { fetchNodes } from "../../api/nodes";
import type { NodeInfo } from "../../api/index";
import type { WorkspaceContext } from "./context";

export function createNodes(ctx: WorkspaceContext, route: RouteLocationNormalizedLoaded, router: Router) {
  const nodes = ref<NodeInfo[]>([]);
  const sourceNodeId = ref("");
  const monitorNodeId = ref("");

  let sourceGeneration = 0;
  let nodeRegistryVersion = 0;

  const captureNodes = computed(() =>
    nodes.value.filter((node) => node.health?.mode === "agent" && node.health.capture_ready),
  );
  const monitorPrefix = computed(() =>
    monitorNodeId.value ? `/nodes/${monitorNodeId.value}` : "",
  );

  const recentMonitorNodes = () =>
    (localStorage.getItem("traffic-monitor-node") || "").split(",").filter(Boolean);

  function chooseMonitorNode(id: string) {
    monitorNodeId.value = id;
    if (id) {
      const history = [id, ...recentMonitorNodes().filter((nodeId) => nodeId !== id)];
      localStorage.setItem("traffic-monitor-node", history.slice(0, 50).join(","));
    }
  }

  function restoreMonitorNode() {
    if (captureNodes.value.some((node) => node.node_id === monitorNodeId.value)) return;
    const recent = recentMonitorNodes().find((id) =>
      captureNodes.value.some((node) => node.node_id === id),
    );
    chooseMonitorNode(
      captureNodes.value.find((node) => node.node_id === recent)?.node_id
        ?? captureNodes.value.find((node) => node.node_id === sourceNodeId.value)?.node_id
        ?? captureNodes.value[0]?.node_id
        ?? "",
    );
  }

  watch(captureNodes, () => {
    if (route.name !== "detail" && ctx.view.value === "monitor") restoreMonitorNode();
  });

  function openContinuous() {
    ctx.view.value = "monitor";
    restoreMonitorNode();
    void loadNodes().catch(() => {});
  }

  const sourceName = computed(() =>
    sourceNodeId.value
      ? nodes.value.find((node) => node.node_id === sourceNodeId.value)?.name ||
        "远程节点"
      : "本地面板",
  );
  const apiPrefix = computed(() =>
    sourceNodeId.value ? `/nodes/${sourceNodeId.value}` : "",
  );

  const scoped = (path: string, nodeId = sourceNodeId.value) =>
    (nodeId ? `/nodes/${nodeId}` : "") + path;

  async function loadNodes(refresh = true) {
    const version = ++nodeRegistryVersion;
    const data = await fetchNodes(refresh);
    if (version === nodeRegistryVersion) nodes.value = data.items;
  }

  function updateNodes(items: NodeInfo[]) {
    nodeRegistryVersion++;
    nodes.value = items;
    if (
      sourceNodeId.value &&
      !items.some((node) => node.node_id === sourceNodeId.value)
    )
      void switchSource("");
  }

  async function switchSource(nodeId: string) {
    ctx.cancelAnalysis();
    const previousView = ctx.view.value;
    const generation = ++sourceGeneration;
    const summary = ++ctx.summaryVersion;
    ctx.flowVersion++;
    ctx.trafficVersion++;
    ctx.historyVersion++;
    sourceNodeId.value = nodeId;
    if (route.name !== "detail" && route.query.node && route.query.node !== nodeId)
      void router.replace({ query: { ...route.query, node: nodeId || undefined } });
    ctx.historySort.value = null;
    ctx.selectedId.value = "";
    ctx.capture.value = null;
    ctx.traffic.value = null;
    ctx.recentCaptures.value = [];
    ctx.history.value = { items: [], total: 0, limit: 10, offset: 0 };
    ctx.loading.value = true;
    ctx.captureLoading.value = false;
    ctx.error.value = "";
    if (["rules", "nodes", "monitor", "storage"].includes(previousView)) {
      ctx.loading.value = false;
      return;
    }
    try {
      await ctx.loadHistory(0);
      if (
        generation !== sourceGeneration ||
        sourceNodeId.value !== nodeId ||
        summary !== ctx.summaryVersion ||
        ctx.view.value !== previousView
      )
        return;
      if (previousView === "history") return;
      if (ctx.history.value.items[0])
        await ctx.selectCapture(ctx.history.value.items[0].capture_id, nodeId);
    } catch (reason) {
      if (generation === sourceGeneration && sourceNodeId.value === nodeId)
        ctx.error.value = ctx.message(reason);
    } finally {
      if (generation === sourceGeneration && sourceNodeId.value === nodeId) {
        ctx.loading.value = false;
      }
    }
  }

  async function openAnalysis() {
    ctx.view.value = "analysis";
    if (!ctx.capture.value && !ctx.loading.value) await switchSource(sourceNodeId.value);
  }

  async function openRemoteCapture(captureId: string, nodeId: string) {
    if (sourceNodeId.value !== nodeId) {
      ctx.recentCaptures.value = [];
      ctx.history.value = { items: [], total: 0, limit: 10, offset: 0 };
    }
    await ctx.selectCapture(captureId, nodeId);
    await ctx.run(() => ctx.loadHistory(0));
  }

  return {
    nodes,
    sourceNodeId,
    monitorNodeId,
    captureNodes,
    monitorPrefix,
    recentMonitorNodes,
    chooseMonitorNode,
    restoreMonitorNode,
    openContinuous,
    sourceName,
    apiPrefix,
    scoped,
    sourceGeneration,
    nodeRegistryVersion,
    loadNodes,
    updateNodes,
    switchSource,
    openAnalysis,
    openRemoteCapture,
  };
}
