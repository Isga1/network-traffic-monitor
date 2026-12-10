# 流量观测台前端

Vue 3 + TypeScript + Vite，提供离线分析、节点管理、远程采集、多数据来源、包浏览与阈值告警。数据包支持筛选、会话联动、协议树、Hex / ASCII 和字段定位；规则在 Web/API 中按当前来源管理，未确认采集请求按节点保存在当前会话以支持幂等重试。开发服务通过 Vite 代理访问 `http://127.0.0.1:8765/api`，生产构建由 FastAPI 托管。

P2.0 增加独立确认的批次清理、字节到字段候选、可拖动和键盘调整的分析工作区，以及 ECharts 饼图/柱状图、图例、缩放平移、PNG/CSV 导出。Lucide 图标与 ECharts 均通过 npm 本地打包，统计页按需加载，生产页面不依赖在线 CDN。桌面与 390px 窄屏包含自动化验收。

P2.0.1（0.4.1）默认自动反选最具体字段，支持独立于锁定状态的三向 Hover 与 Tooltip。`src/packet-fields.ts` 在载入协议树时建立字段区间索引，点击和 Hover 复用相同规则；字节来源的选中保留 Hex 页码，Hover 不触发请求、展开、分页或滚动。API 和后端数据结构沿用 P2.0。

```powershell
npm ci
npm run dev
npm run build
npm run test:unit
npm run test:e2e
```

`build` 同时执行 TypeScript 检查和生产构建。浏览器验收使用正在运行的后端、真实样例文件和 Google Chrome，默认地址为 `http://127.0.0.1:8765`，可通过 `E2E_BASE_URL` 覆盖。

完整启动、配置与统计口径见[项目说明](../README.md)。
