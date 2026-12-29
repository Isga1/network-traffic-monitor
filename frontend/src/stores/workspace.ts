import { useRoute, useRouter } from "vue-router";
import { createAnalysis } from "./workspace/analysis";
import type { WorkspaceContext } from "./workspace/context";
import { createHistory } from "./workspace/history";
import { createNodes } from "./workspace/nodes";
import { createSession } from "./workspace/session";
import { createShared } from "./workspace/shared";
import { createUi } from "./workspace/ui";
import { createUploads } from "./workspace/uploads";

﻿import { defineStore } from "pinia";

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
  };
});

export type WorkspaceStore = ReturnType<typeof useWorkspaceStore>;
