# 流量观测台前端

Vue 3 + TypeScript + Vite，提供离线分析、节点管理、远程采集、多数据来源、包浏览与阈值告警。数据包支持筛选、会话联动、协议树、Hex / ASCII 和字段定位；规则在 Web/API 中按当前来源管理，未确认采集请求按节点保存在当前会话以支持幂等重试。开发服务通过 Vite 代理访问 `http://127.0.0.1:8765/api`，生产构建由 FastAPI 托管。

```powershell
npm ci
npm run dev
npm run build
npm run test:e2e
```

`build` 同时执行 TypeScript 检查和生产构建。浏览器验收使用正在运行的后端、真实样例文件和 Google Chrome，默认地址为 `http://127.0.0.1:8765`，可通过 `E2E_BASE_URL` 覆盖。

完整启动、配置与统计口径见[项目说明](../README.md)。
