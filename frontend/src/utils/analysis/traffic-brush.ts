import type { AxisRange } from "@/types/analysis";

export type BrushPart = "start" | "end" | "move";
export const clickThreshold = 3;
const clamp = (n: number, low: number, high: number) => Math.max(low, Math.min(high, n));

// The origin and width refer to the entire plot, including both shaded areas.
// Keep sub-millisecond motion during a gesture. Only the submitted range is rounded.
export function trafficBrush(axis: AxisRange, width: number) {
  const span = axis.end - axis.start;
  const timePerPixel = span / width;
  const minimum = Math.min(span, Math.ceil(14 * timePerPixel));
  const at = (x: number) => axis.start + clamp(x, 0, width) * timePerPixel;

  function place(start: number, size: number): AxisRange {
    const bounded = clamp(start, axis.start, axis.end - size);
    return { start: bounded, end: bounded + size };
  }

  function create(origin: number, pointer: number): AxisRange {
    if (Math.abs(pointer - origin) < clickThreshold) return place(at(pointer) - minimum / 2, minimum);
    const start = at(Math.min(origin, pointer));
    const end = at(Math.max(origin, pointer));
    if (end - start >= minimum) return { start, end };
    return place(pointer < origin ? end - minimum : start, minimum);
  }

  function adjust(range: AxisRange, part: BrushPart, delta: number): AxisRange {
    // An explicitly typed time range can be narrower than the pointer minimum.
    if (part === "start")
      return { ...range, start: clamp(range.start + delta, axis.start, Math.max(axis.start, range.end - minimum)) };
    if (part === "end")
      return { ...range, end: clamp(range.end + delta, Math.min(axis.end, range.start + minimum), axis.end) };
    return place(range.start + delta, range.end - range.start);
  }

  // Chromium OverviewGrid uses a factor of 1.1 per 53 CSS pixels of wheel travel.
  function zoom(range: AxisRange, x: number, delta: number): AxisRange {
    const anchor = at(x);
    const size = range.end - range.start;
    if (delta < 0 && size <= minimum) return range;
    const next = clamp(size * 1.1 ** (delta / 53), minimum, span);
    if (size === next) return range;
    return place(anchor + (range.start - anchor) * (next / size), next);
  }

  return { minimum, timePerPixel, create, adjust, zoom };
}
