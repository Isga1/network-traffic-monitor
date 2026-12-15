export type OfflineMode = "full" | "auto" | "summary";

export interface OfflineAnalysis {
  requested: OfflineMode;
  published: "full" | "flows" | "summary" | null;
  reason: string | null;
  thresholds: "available" | "unavailable" | null;
  retained: { packets: boolean; flows: boolean; raw: "L0" | "L1" | null } | null;
}

export const offlineLevel = { full: "完整明细", flows: "会话明细", summary: "仅摘要" };

const reasons: Record<string, string> = {
  l2_estimate: "预计 L2 空间不足",
  l2_quota: "入库时 L2 配额校验未通过",
  stage_limit: "逐包暂存达到容量上限",
  flow_limit: "会话数达到解析内存上限",
  disk_watermark: "磁盘安全水位限制",
  wal_budget: "SQLite WAL 达到导入预算",
  writer_budget: "达到写锁等待或写事务时限",
  write_volume: "明细预计写入量超过单次预算",
  live_backlog: "节点正在处理实时分段积压",
  publication_interrupted: "服务重启中断明细发布",
  detail_publication_failed: "明细发布失败，已保存可用结果",
};

export function offlineReason(reason?: string | null): string {
  return reason ? reasons[reason] || "部分明细未完成" : "";
}
