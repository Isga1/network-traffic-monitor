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

- 首页 `/` 和详情 `/node/:nodeId` 共用 `StatusView.vue`，本地面板使用 `/node/local`。首页显示在线节点的最近批次、存储用量和远程监控状态，概览按需加载趋势图与最近五条记录。页面可见时每 15 秒读取状态，手动刷新会主动检查节点。
- 节点详情通过 `?tab=monitor`、`?tab=analysis`、`?tab=history` 进入相应视图。`NodeWorkspace.vue` 仅绑定已登记的当前节点，切换节点时释放旧的查询和选择。清理和删除操作在后台批次管理中进行。
- `/admin` 默认进入节点管理。侧栏包含节点、告警规则、存储策略、离线导入、批次管理和外观设置。原有的 `/admin/analysis`、`/admin/monitor` 与所有无前缀的旧地址仍可使用。后台数据来源选择与全局弹层由 `App.vue` 管理。
- 主题默认跟随系统。`stores/theme.ts` 从浏览器读取 `ntm.*` 偏好并兼容旧的 `monitor-theme`。在 `/admin/appearance` 中选择玻璃预设、渐变或湖景背景、卡片尺寸和动画效果。背景与图标均为本地资源。
- 状态：`src/stores/workspace.ts` 使用 Pinia 管理跨页面共享状态（当前来源节点、选中的批次/监控窗口、上传队列、轮询与查询缓存状态）。页面内局部状态仍保留在各自视图/组件中，后续可按领域继续拆分为独立 store。
- UI：`src/components/ui/` 提供 shadcn-vue 风格基础组件，Tailwind CSS v4 提供工具类与设计令牌，`assets/glass.css` 统一 Glassmorphism 视觉；`components/states/` 统一加载态、错误态与空状态。
- 复用逻辑：`src/composables/` 提供 `usePolling`、`usePagination`、`useAsyncRequest`；`src/api/` 与 `src/types/` 按领域拆分请求、格式化与类型定义。

完整启动、配置与统计口径见[项目说明](../README.md)。
