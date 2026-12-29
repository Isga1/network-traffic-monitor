import type { IPStats, Page } from "./common";

export interface TimeRange { start: string; end: string }
export type AxisRange = { start: number; end: number };
export type IPPage = Page<IPStats> & { window_packets: number; unassigned_packets: number };
