import { ref, watch } from "vue";
import type { RouteLocationNormalizedLoaded, Router } from "vue-router";
import { APIError } from "@/api/client";
import { fetchImportJob, fetchImportJobs } from "@/api/imports";
import { fetchHealth } from "@/api/system";
import type { Health, ImportJob, Page } from "@/types";
import type { ViewName } from "../../router/names";
import type { WorkspaceContext } from "./context";

export function createSession(
  ctx: WorkspaceContext,
  route: RouteLocationNormalizedLoaded,
  router: Router,
) {
  const health = ref<Health | null>(null);
  const jobs = ref<Page<ImportJob>>({
    items: [],
    total: 0,
    limit: 10,
    offset: 0,
  });
  let polling = false;

  async function loadJobs(offset = jobs.value.offset) {
    jobs.value = await fetchImportJobs(offset);
  }

  async function refresh() {
    ctx.loading.value = true;
    await ctx.run(async () => {
      health.value = await fetchHealth();
      if (ctx.disposed) return;
      ctx.connectionError.value = "";
      const offline =
        ctx.view.value === "nodes" &&
        ctx.nodes.value.some(
          (node: any) =>
            node.node_id === ctx.sourceNodeId.value && node.reachability !== "online",
        );
      await Promise.all([offline ? undefined : ctx.loadHistory(), loadJobs()]);
      if (
        !ctx.selectedId.value &&
        ctx.history.value.items[0] &&
        ctx.view.value === "analysis"
      )
        await ctx.selectCapture(ctx.history.value.items[0].capture_id);
    });
    ctx.loading.value = false;
  }

  async function pollJobs() {
    if (polling || ctx.disposed) return;
    polling = true;
    try {
      if (
        ctx.currentJob.value &&
        ["queued", "analyzing"].includes(ctx.currentJob.value.status)
      ) {
        const id = ctx.currentJob.value.import_id;
        const job = await fetchImportJob(id);
        if (ctx.disposed) return;
        if (ctx.currentJob.value?.import_id === id) {
          ctx.currentJob.value = job;
          if (job.status === "completed" && job.capture_id) {
            if (
              !ctx.showUpload.value &&
              ["analysis", "history", "tasks"].includes(ctx.view.value)
            )
              await ctx.selectCapture(job.capture_id, "");
            await Promise.all([ctx.loadHistory(0), loadJobs(0)]);
          }
        }
      }
      const pendingEntries = ctx.uploadEntries.value.filter(
        (entry: any) =>
          entry.job?.status === "queued" || entry.job?.status === "analyzing",
      );
      let newResult = false;
      for (const entry of pendingEntries) {
        const id = entry.job!.import_id;
        try {
          const job = await fetchImportJob(id);
          if (ctx.disposed) return;
          if (entry.job?.import_id === id) entry.job = job;
          if (job.status === "completed") newResult = true;
        } catch (reason) {
          if (
            reason instanceof APIError &&
            reason.status === 404 &&
            entry.job?.import_id === id
          ) {
            entry.validation = "此导入记录已删除";
            entry.job = null;
          } else throw reason;
        }
      }
      if (newResult) await ctx.loadHistory();
      if (
        ctx.view.value === "tasks" ||
        jobs.value.items.some((job) =>
          ["queued", "analyzing"].includes(job.status),
        )
      ) {
        const wasPending = jobs.value.items.some((job) =>
          ["queued", "analyzing"].includes(job.status),
        );
        await loadJobs();
        if (wasPending) await ctx.loadHistory();
      }
      ctx.connectionError.value = "";
    } catch (reason) {
      ctx.connectionError.value = `状态刷新失败：${ctx.message(reason)}`;
    } finally {
      polling = false;
    }
  }

  async function initialize() {
    ctx.disposed = false;
    const nodeId = route.query.node;
    if (typeof nodeId === "string" && nodeId) {
      await ctx.run(() => ctx.loadNodes(false));
      if (ctx.disposed || route.query.node !== nodeId) return;
      const source = ctx.nodes.value.find((node: any) => node.node_id === nodeId);
      if (!source) {
        ctx.error.value ||= "节点不存在或已移除";
        await router.replace({ name: "nodes" });
        return;
      }
      ctx.sourceNodeId.value = nodeId;
      if (source.health?.capture_ready) ctx.chooseMonitorNode(nodeId);
    }
    await refresh();
    if (ctx.disposed) return;
    if (!ctx.sourceNodeId.value && ctx.view.value !== "nodes")
      void ctx.loadNodes().catch(() => {});
    const restored = jobs.value.items.find((job) =>
      ["queued", "analyzing"].includes(job.status),
    );
    if (restored) ctx.currentJob.value = restored;
  }

  function dispose() {
    ctx.disposed = true;
    ctx.cancelAnalysis();
  }

  watch(
    () => route.name,
    (name) => {
      if (!name || name === "detail" || name === "home") return;
      const current = name as ViewName;
      ctx.view.value = current;
      if (current === "history") void ctx.run(() => ctx.loadHistory());
      else if (current === "tasks") void ctx.run(() => loadJobs());
      else if (current === "monitor") {
        ctx.restoreMonitorNode();
        void ctx.loadNodes().catch(() => {});
      }
    },
  );

  return {
    health,
    jobs,
    polling,
    loadJobs,
    refresh,
    pollJobs,
    initialize,
    dispose,
  };
}
