export type LocalIpMode = "auto" | "manual";

export interface LocalIpStatus {
  mode: LocalIpMode;
  reason: string | null;
  message?: string;
}

export interface DirectionStatistics {
  unknown_packets: number;
  unknown_bytes: number;
  accounted_packets: number;
  accounted_bytes: number;
  unknown_packet_ratio: number | null;
  unknown_byte_ratio: number | null;
}

export function localIpPayload(mode: LocalIpMode, input: string): string[] | null {
  if (mode === "auto") return null;
  const addresses = input.split(/[,，\s]+/).filter(Boolean);
  return addresses.length ? addresses : null;
}

const reasons: Record<string, string> = {
  no_interface_addresses: "所选网卡没有可用的 IPv4／IPv6 地址",
  address_source_unavailable: "节点采集工具只返回了网卡名称，无法读取地址",
  interface_unavailable: "所选网卡已不可用",
  address_query_failed: "节点查询本机地址失败",
  address_refresh_pending: "正在重新识别本机地址",
  manual_empty: "任务未指定用于方向识别的地址",
};

export function localIpReason(reason?: string | null): string {
  return reason ? reasons[reason] || "节点未能识别本机地址" : "";
}

const percent = new Intl.NumberFormat("zh-CN", { style: "percent", maximumFractionDigits: 1 });
export function unknownDirection(stats?: DirectionStatistics | null): string {
  if (!stats || stats.unknown_packet_ratio === null) return "";
  const packetRatio = percent.format(stats.unknown_packet_ratio);
  const byteRatio = stats.unknown_byte_ratio === null ? "" : ` · 字节 ${percent.format(stats.unknown_byte_ratio)}`;
  return `未知方向 · 报文 ${packetRatio}${byteRatio}`;
}
