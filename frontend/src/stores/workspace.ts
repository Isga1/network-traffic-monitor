import { defineStore } from "pinia";
import { useRoute, useRouter } from "vue-router";
import { offlineLevel, offlineReason } from "../offline-analysis";
import { localIpReason, unknownDirection } from "../local-addresses";
import { checkedPage, nextSort, usePageSize } from "../table-query";
import { batchStates, captureSelectionLimit, exportArchive } from "../batch-files";
import {
  APIError,
  request,
  query,
  querySignal,
  newRequestId as importRequestId,
  number,
  bytes,
  date,
  directions,
  monitorStates,
  states,
} from "../api/index";
import type { WorkspaceContext } from "./workspace/context";
import { createShared } from "./workspace/shared";
import { createUi } from "./workspace/ui";
import { createNodes } from "./workspace/nodes";
import { createAnalysis } from "./workspace/analysis";
import { createHistory } from "./workspace/history";
import { createSession } from "./workspace/session";
import { createUploads } from "./workspace/uploads";

export const useWorkspaceStore = defineStore("workspace", () => {
  const route = useRoute();
  const router = useRouter();
  const ctx: WorkspaceContext = {};

  const shared = createShared(ctx);
  Object.assign(ctx, shared);
  const ui = createUi(ctx, route, router);
  Object.assign(ctx, ui);
  const nodes = createNodes(ctx, route, router);
  Object.assign(ctx, nodes);
  const analysis = createAnalysis(ctx);
  Object.assign(ctx, analysis);
  const history = createHistory(ctx);
  Object.assign(ctx, history);
  const session = createSession(ctx, route, router);
  Object.assign(ctx, session);
  const uploads = createUploads(ctx, route);
  Object.assign(ctx, uploads);

  return {
    ...shared,
    ...ui,
    ...nodes,
    ...analysis,
    ...history,
    ...session,
    ...uploads,
    APIError,
    request,
    query,
    querySignal,
    importRequestId,
    number,
    bytes,
    date,
    directions,
    monitorStates,
    states,
    offlineLevel,
    offlineReason,
    localIpReason,
    unknownDirection,
    checkedPage,
    nextSort,
    usePageSize,
    batchStates,
    captureSelectionLimit,
    exportArchive,
  };
});

export type WorkspaceStore = ReturnType<typeof useWorkspaceStore>;
