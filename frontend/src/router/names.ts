export const viewNames = [
  "home",
  "node-detail",
  "admin-nodes",
  "admin-rules",
  "admin-storage",
  "admin-tasks",
  "admin-history",
  "admin-appearance",
  // Legacy virtual view names kept for internal store compatibility
  "analysis",
  "history",
  "tasks",
  "nodes",
  "rules",
  "monitor",
  "storage",
] as const;

export type ViewName = (typeof viewNames)[number];
