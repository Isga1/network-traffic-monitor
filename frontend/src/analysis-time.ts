export interface TimeRange { start: string; end: string }
export type AxisRange = { start: number; end: number };

export function localInput(iso: string) {
  if (!iso) return "";
  const value = new Date(iso);
  return new Date(value.getTime() - value.getTimezoneOffset() * 60_000).toISOString().replace(/(\.000)?Z$/, "");
}

export function intersectRanges(scope: TimeRange | undefined, filter: TimeRange): TimeRange {
  const start = [scope?.start || "", filter.start].sort().at(-1)!;
  const [end = ""] = [scope?.end || "", filter.end].filter(Boolean).sort();
  return { start, end };
}

export function trafficGrain(range: TimeRange): number {
  const seconds = (Date.parse(range.end) - Date.parse(range.start)) / 1000;
  if (seconds > 3600 * 60) return 3600;
  if (seconds > 3600) return 60;
  return 1;
}
