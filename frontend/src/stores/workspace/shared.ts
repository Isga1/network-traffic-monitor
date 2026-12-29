import { ref } from "vue";
import { useAsyncRequest } from "../../composables/useAsyncRequest";
import type { WorkspaceContext } from "./context";

const message = (value: unknown) =>
  value instanceof Error ? value.message : "请求失败，请稍后重试";

export function createShared(ctx: WorkspaceContext) {
  const error = ref("");
  const connectionError = ref("");
  const loading = ref(true);
  const actionRunner = useAsyncRequest();
  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;

  async function run(action: () => Promise<unknown>) {
    error.value = "";
    await actionRunner.run(action);
    if (actionRunner.error.value) error.value = actionRunner.error.value;
  }

  function cancelAnalysis() {
    ctx.scopeController?.abort();
    ctx.flowController?.abort();
    ctx.trafficController?.abort();
  }

  Object.assign(ctx, {
    error,
    connectionError,
    loading,
    disposed: false,
    historyVersion: 0,
    sourceGeneration: 0,
    nodeRegistryVersion: 0,
    summaryVersion: 0,
    flowVersion: 0,
    trafficVersion: 0,
    scopeRequest: 0,
    scopeDataVersion: undefined as number | undefined,
    scopeController: undefined as AbortController | undefined,
    flowController: undefined as AbortController | undefined,
    trafficController: undefined as AbortController | undefined,
  });

  return {
    error,
    connectionError,
    loading,
    disposed: false,
    historyVersion: 0,
    sourceGeneration: 0,
    nodeRegistryVersion: 0,
    summaryVersion: 0,
    flowVersion: 0,
    trafficVersion: 0,
    scopeRequest: 0,
    scopeDataVersion: ctx.scopeDataVersion,
    scopeController: ctx.scopeController,
    flowController: ctx.flowController,
    trafficController: ctx.trafficController,
    timezone,
    message,
    run,
    cancelAnalysis,
  };
}
