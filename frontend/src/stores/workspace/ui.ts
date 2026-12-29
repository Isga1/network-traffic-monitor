import { computed, ref } from "vue";
import type { RouteLocationNormalizedLoaded, Router } from "vue-router";
import type { TimeRange } from "@/types/analysis";
import type { DetectionEvent } from "@/types/detection";
import { localInput } from "@/utils/analysis/time";
import { detailTab, type ViewName } from "../../router/names";
import type { WorkspaceContext } from "./context";

export function createUi(ctx: WorkspaceContext, route: RouteLocationNormalizedLoaded, router: Router) {
  const routeView = ref<ViewName>(
    route.name === "detail" ? "analysis" : (route.name as ViewName),
  );
  const view = computed<ViewName>({
    get: () => routeView.value,
    set: (value) => {
      if (ctx.disposed) return;
      routeView.value = value;
      if (route.name === "detail" && detailTab(value) !== "overview") {
        if (route.query.tab !== value) void router.replace({ query: { tab: value } });
      } else if (route.name !== value) {
        const node = value === "monitor" ? ctx.monitorNodeId.value : ctx.sourceNodeId.value;
        void router.push({ name: value, query: node ? { node } : {} });
      }
    },
  });

  function navigate(name: ViewName) {
    if (view.value === name) {
      if (name === "history") void ctx.run(() => ctx.loadHistory());
      else if (name === "tasks") void ctx.run(() => ctx.loadJobs());
      return;
    }
    view.value = name;
  }

  const analysisTab = ref<"overview" | "packets" | "alerts" | "insights" | "ips" | "events">(
    "overview",
  );
  const ipOpened = ref(false);
  const ipDrill = ref("");
  const ipDrillSide = ref<"remote" | "source" | "destination" | "any">("any");
  const eventDrill = ref<DetectionEvent | null>(null);
  const addressEditor = ref<string | null>(null);
  const packetFlowId = ref<number | null>(null);

  const pageTitle = computed(() =>
    route.name === "analysis"
      ? ctx.sourceNodeId.value
        ? "节点流量分析"
        : "离线流量分析"
      : route.meta.title,
  );
  const pageDescription = computed(() => route.meta.description);

  function openIps() {
    ipOpened.value = true;
    analysisTab.value = "ips";
    ipDrill.value = "";
    eventDrill.value = null;
  }

  function drillIp(
    ip: string,
    target: "overview" | "packets",
    side: typeof ipDrillSide.value,
  ) {
    eventDrill.value = null;
    ipDrill.value = ip;
    ipDrillSide.value = side;
    packetFlowId.value = null;
    analysisTab.value = target;
    if (target === "overview") {
      Object.assign(ctx.filters, { ip, port: "", protocol: "", direction: "" });
      void ctx.applyFilters();
    }
  }

  function showPackets(flowId: number | null = null) {
    packetFlowId.value = flowId;
    analysisTab.value = "packets";
  }

  function showEvidence(event: DetectionEvent) {
    eventDrill.value = event;
    ipDrill.value = event.source_ip;
    ipDrillSide.value = "any";
    const { start, end } = event.evidence;
    Object.assign(ctx.range, { start: localInput(start), end: localInput(end) });
    void ctx.commitSelection({ start, end } as TimeRange);
    showPackets();
  }

  function returnEvents() {
    eventDrill.value = null;
    ipDrill.value = "";
    analysisTab.value = "events";
  }

  function addressSaved() {
    ctx.scopeTick.value++;
    if (analysisTab.value === "overview")
      void ctx.run(() => ctx.loadFlows(ctx.flows.value.offset, true));
  }

  return {
    view,
    navigate,
    analysisTab,
    ipOpened,
    ipDrill,
    ipDrillSide,
    eventDrill,
    addressEditor,
    packetFlowId,
    pageTitle,
    pageDescription,
    openIps,
    drillIp,
    showEvidence,
    returnEvents,
    addressSaved,
    showPackets,
  };
}
