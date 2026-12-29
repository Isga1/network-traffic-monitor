export const nodeStates: Record<string, string> = {
  online: "在线",
  offline: "离线",
  timeout: "连接超时",
  unauthorized: "令牌无效",
  invalid: "服务不兼容",
  unknown: "待检查",
};
export const monitorStates: Record<string, string> = {
  running: "实时更新",
  paused: "已暂停",
  completed: "已停止",
  interrupted: "重启中断",
  queued: "等待启动",
  stopping: "正在结束",
};
export const captureStates = {
  queued: "等待采集",
  capturing: "正在采集",
  analyzing: "正在解析",
  completed: "已完成",
  failed: "失败",
  cancelled: "已取消",
};
export const directions = {
  inbound: "入站",
  outbound: "出站",
  unknown: "未知",
};
export const states = {
  queued: "等待解析",
  analyzing: "正在解析",
  completed: "导入完成",
  failed: "导入失败",
};
