# 流量观测台前端

Vue 3 + TypeScript + Vite，提供离线分析、节点管理、远程采集、多数据来源、包浏览与阈值告警。数据包支持筛选、会话联动、协议树、Hex / ASCII 和字段定位；规则在 Web/API 中按当前来源管理，未确认采集请求按节点保存在当前会话以支持幂等重试。开发服务通过 Vite 代理访问 `http://127.0.0.1:8765/api`，生产构建由 FastAPI 托管。

P2.0 增加独立确认的批次清理、字节到字段候选、可拖动和键盘调整的分析工作区，以及 ECharts 饼图/柱状图、图例、缩放平移、PNG/CSV 导出。Lucide 图标与 ECharts 均通过 npm 本地打包，统计页按需加载，生产页面不依赖在线 CDN。桌面与 390px 窄屏包含自动化验收。

P2.0.1（0.4.1）默认自动反选最具体字段，支持独立于锁定状态的三向 Hover 与 Tooltip。`src/packet-fields.ts` 在载入协议树时建立字段区间索引，点击和 Hover 复用相同规则；字节来源的选中保留 Hex 页码，Hover 不触发请求、展开、分页或滚动。API 和后端数据结构沿用 P2.0。

P2.1（0.5.0）增加持续监控、2 秒轮询的闭合分段曲线、状态/延迟/缺口与分段入口、分层存储策略及容量水位、后台节点健康刷新、一次性安装注册凭据与轮换。历史曲线支持秒/分钟/小时粒度。实时页不把未观察到的区间补零；停止且没有观测数据时不继续显示等待解析。

```powershell
npm ci
npm run dev
npm run build
npm run test:unit
npm run test:e2e
```

`build` 同时执行 TypeScript 检查和生产构建。浏览器验收使用正在运行的后端、真实样例文件和 Google Chrome，默认地址为 `http://127.0.0.1:8765`，可通过 `E2E_BASE_URL` 覆盖。

## 前端架构

- 首页 `/` 和只读详情 `/node/:nodeId` 共用 `StatusView.vue`。本地面板使用 `/node/local`。首页只读取在线节点最近一条历史和容量，进入详情后再加载趋势图与最近五条记录。后台健康检查由 Panel 执行，页面可见时每 15 秒读取一次状态，手动刷新会主动检查节点。
- `/admin` 默认进入节点管理。后台页面为 `/admin/analysis`、`/admin/history`、`/admin/tasks`、`/admin/nodes`、`/admin/rules`、`/admin/monitor` 和 `/admin/storage`。原有无前缀的地址仍可使用。后台的侧栏、数据来源选择与全局弹层由 `App.vue` 管理。
- 亮色与暗夜主题默认跟随系统，手动切换后使用浏览器的 `monitor-theme` 偏好。背景图随前端打包。`assets/glass.css` 定义主题颜色和毛玻璃样式，`assets/status.css` 负责节点布局。
- 状态：`src/stores/workspace.ts` 使用 Pinia 管理跨页面共享状态（当前来源节点、选中的批次/监控窗口、上传队列、轮询与查询缓存状态）。页面内局部状态仍保留在各自视图/组件中，后续可按领域继续拆分为独立 store。
- UI：`src/components/ui/` 提供 shadcn-vue 风格基础组件，Tailwind CSS v4 提供工具类与设计令牌，`assets/glass.css` 统一 Glassmorphism 视觉；`components/states/` 统一加载态、错误态与空状态。
- 复用逻辑：`src/composables/` 提供 `usePolling`、`usePagination`、`useAsyncRequest`；`src/api/` 与 `src/types/` 按领域拆分请求、格式化与类型定义。

完整启动、配置与统计口径见[项目说明](../README.md)。
