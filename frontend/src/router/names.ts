export const viewNames = [
  "analysis",
  "history",
  "tasks",
  "nodes",
  "rules",
  "monitor",
  "storage",
] as const;

export type ViewName = (typeof viewNames)[number];
