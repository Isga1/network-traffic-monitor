export const viewNames = [
  "analysis",
  "history",
  "tasks",
  "nodes",
  "rules",
  "monitor",
  "storage",
  "appearance",
] as const;

export type ViewName = (typeof viewNames)[number];

export function detailTab(value: unknown) {
  return value === "monitor" || value === "analysis" || value === "history" ? value : "overview";
}
