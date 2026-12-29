# 首期 P0 交付与验收记录

验收日期：2026-12-09。依据 `network-traffic-workplan.md` 和 `network-traffic-backend-api.md` 的 P0 范围实现。

## 交付内容

| 目标 | 实现与验证 |
| --- | --- |
| PCAP / PCAPNG 上传 | 中文面板支持选择与拖拽；后端校验扩展名、文件头、本机 IP、上传大小及原包配额；以 UUID 保存文件 |
| 后台导入状态 | 202 返回独立 import_id，后台依次进入 queued、analyzing、completed 或 failed；支持轮询、已读取包数和可读错误 |
| 历史批次 | SQLite 持久化，成功批次分页查询；失败任务保留在任务页，不出现在分析结果中；同文件重复导入相互隔离 |
| 双向流 | IPv4 / IPv6 上的 TCP / UDP，稳定排序端点，批次内双向五元组聚合；展示两方向包数、原始帧字节数与首末包时间 |
| 双向流筛选 | IP、端口、协议、会话发起方向、重叠时间范围和固定排序分页 |
| 秒级曲线 | 按真实包时间归入 UTC 秒桶；包方向筛选；覆盖内空秒补零、区间查询和分页；前端可切换字节 / 包数并交互查看 |
| 方向口径 | TCP SYN 未置 ACK 的发起方用于会话方向；包方向独立计算；缺少握手、方向冲突、未指定本机 IP、两端均匹配或均不匹配时为未知 |
| 持久化与恢复 | 流、时间桶、成功状态事务提交；服务重启后仍能查询；异常中断任务变为 failed / IMPORT_INTERRUPTED；清除未入库的 UUID 孤立上传 |
| 容量管理 | 默认单文件 128 MiB、原包配额 1 GiB、保留 7 天；过期或空间不足时清理最早已结束批次的原包，汇总保留 |
| 运行方式 | PowerShell 启动脚本、前后端开发启动、FastAPI 托管生产构建、Dockerfile 与 Compose |

共享核心位于 `backend/core/analyzer.py`，不依赖 FastAPI 或数据库，便于后续 Agent 复用。SQLite 表包括 captures、flows、traffic_buckets；后者具有批次、UTC 秒、方向的唯一约束。

## 指定样例验收

文件：`document/testdata/tcp-baseline.pcapng`；本机 IP：`172.18.19.4`。

| 指标 | 实测结果 |
| --- | --- |
| 总包数 | 1,379 |
| 纳入流与曲线统计的包数 | 1,379 |
| 未纳入统计的包数 | 0 |
| 双向五元组 | 36 |
| 原始帧总字节数 | 597,372 B（583.37 KiB） |
| 流计数之和 | 1,379 包 / 597,372 B |
| 秒桶计数之和 | 1,379 包 / 597,372 B |
| 曲线覆盖秒数 | 60 个 UTC 秒桶 |
| 首末包跨度 | 约 58.59 秒 |
| 重启后的查询 | 相同 capture_id、摘要、36 组流及秒级统计仍可查询 |

60 个秒桶包含首末包所在的两个边界秒，因此与首末包时间差的 58.59 秒并不相同。

## 验证结果

- 后端：`.venv/Scripts/python.exe -m pytest -q`，**12 passed**。覆盖真实 TShark 样例解析、合成 IPv4 / IPv6 TCP / UDP、原始帧长、未知与冲突方向、时间边界、空捕获、纳秒秒边界、损坏文件原子失败、解析超时、配额与保留、重启恢复及重复导入。
- 重启验证包含两个独立服务进程：首个进程接收并完成导入，正常退出后启动第二个进程，在相同 SQLite 目录查询同一批次并核对全部计数。
- 前端：`npm --prefix frontend run build`，TypeScript 类型检查和生产构建均通过。
- 浏览器：`npm --prefix frontend run test:e2e`，**1 passed**。使用真实后端和 Google Chrome，覆盖上传、自动进入结果、曲线、筛选、翻页、历史回查、刷新恢复、弹窗键盘操作及 390px 窄屏无页面横向溢出；无页面 JavaScript 异常。
- 依赖：`pip check` 通过；前端安装时审计无漏洞。测试输出有两条上游依赖弃用提示，不影响用例通过。
- Docker：`docker compose config --quiet` 通过。本机 Docker Desktop 引擎未运行，镜像构建及容器运行未验收。

本机验证环境：Python 3.10.11、Node.js 26.13.1、TShark 4.4.7。前端依赖由 package-lock.json 固定，后端直接依赖在 requirements 文件中固定版本。

## 查看与复现

本地面板：**http://127.0.0.1:8765**；OpenAPI 文档：**http://127.0.0.1:8765/docs**。使用 8765 是因为当前 Windows 环境不允许绑定 8000。

启动、配置、接口与复现命令见[项目说明](../../README.md)。浏览器验收截图位于 [桌面截图](../../artifacts/analysis-desktop.png) 与 [窄屏截图](../../artifacts/analysis-mobile.png)，接口计数记录位于 [JSON 验收记录](../../artifacts/p0-acceptance.json)。artifacts 和运行数据不进入版本控制，可通过测试重新生成。

P0.5 的包列表、协议字段、Hex，以及 P1 的远程采集、多节点、异常规则与告警留待相应阶段。登录方案与应用层统计范围仍按原需求保留为待确认事项。
