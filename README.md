# 基于 Python 和 Wireshark 的网络流量分析与异常检测系统

首期 P0 已实现离线 PCAP / PCAPNG 上传、后台导入状态、历史批次、双向流筛选与秒级流量曲线。Vue 3 + TypeScript 提供中文面板，Python + FastAPI 调用真实 TShark 解析，SQLite 保存分析结果。

需求依据：[开发工作表](document/network-traffic-workplan.md)、[接口设计](document/network-traffic-backend-api.md)。P0.5 的包列表、协议字段、Hex，以及 P1 的远程采集、多节点、异常检测和告警属于后续阶段。

## 启动

环境：Python 3.10+、Node.js `^22.18.0 || >=24.12.0`、Wireshark / TShark。Windows 自动查找 `C:\Program Files\Wireshark\tshark.exe`，也支持 PATH 或环境变量 `TSHARK_PATH`。

在项目根目录运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start.ps1
```

首次运行会创建虚拟环境、安装缺失的后端依赖、安装并构建前端。访问 **http://127.0.0.1:8765**，接口文档位于 **http://127.0.0.1:8765/docs**。修改前端后使用 `-Rebuild`，更换端口使用 `-Port 8080`。按 Ctrl+C 停止服务。

也可以手动运行（PowerShell）：

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
.venv/Scripts/python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8765 --workers 1
```

Linux 使用 `python3 -m venv .venv` 和 `.venv/bin/python`；通过系统包管理器安装 `tshark`。离线分析不需要实时抓包权限。

前端开发时分别启动后端和 `npm --prefix frontend run dev`，访问 Vite 输出的地址。Vite 将 `/api` 代理到 `127.0.0.1:8765`。生产构建由 FastAPI 同源托管。

## 使用与验收

1. 点击“导入抓包文件”，选择 `document/testdata/tcp-baseline.pcapng`。
2. 本机 IP 可填 `172.18.19.4`，用于识别包的入站和出站方向；来源标签可自定义。
3. 上传返回后，后台经过 `queued → analyzing → completed`，页面自动打开结果。任务页可查看失败原因与已读取包数。
4. 样例应显示 **1,379 包、36 组双向会话、597,372 字节**，覆盖 60 个 UTC 秒桶。全部包均纳入统计。
5. 可按 IP、端口、TCP / UDP、会话发起方向筛选，按时间范围查询；曲线支持包方向筛选、字节 / 包数切换、悬停及左右键查看秒级数据。
6. 停止并重新启动服务，在历史批次中仍可查询相同结果。同一个文件重复导入会建立独立批次。

页面使用浏览器本地时区展示时间，API 使用 UTC RFC 3339。所有查询范围均为 `[start, end)`。曲线的时间参数须对齐整秒，默认每页 3,600 秒，最多 10,000 秒；仅在该批次首末包覆盖范围内补零。

## 统计口径

- 支持 TShark 可完整提取端点的 IPv4 / IPv6 TCP、UDP；隧道包使用最内层 IP 及其传输层端点。其他包计入总包数，另行报告未纳入统计包数。
- 所有字节数均为原始帧长 `frame.len`，不使用实际捕获长度或 TCP 负载长度。流与曲线采用相同的统计范围。
- 对 `(IP, port)` 端点按 IP 版本、IP 数值、端口排序，协议 + 有序端点对构成批次内双向五元组。同一五元组的多次建连可合并。
- 会话方向由 TCP SYN（ACK 未置位）的发起端与本机 IP 判定。未捕获握手、发起端冲突、UDP 等情形为未知。SYN 重传不产生额外会话。
- 包方向单独判定：外部 → 本机为入站，本机 → 外部为出站；两端均匹配、均不匹配或未指定本机 IP 时为未知。入站会话的响应包可以属于出站。
- 流的时间筛选选择与查询区间重叠的聚合记录，记录中的计数仍为整条流的累计值；曲线返回所选秒桶的计数。
- 非成功批次不出现在结果查询中。流、时间桶与成功状态在同一个 SQLite 事务内提交；异常文件即使已读出部分包，也不会留下可见的半成品结果。

## 接口

统一前缀 `/api/v1`，详细响应模型可见 `/docs`。

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/health` | TShark 检查、解析就绪状态与存储限额 |
| POST | `/imports` | multipart：`file`、可重复的 `local_ips`、`source_label`；返回 202 |
| GET | `/imports` | 分页列出所有导入任务，包含失败任务 |
| GET | `/imports/{import_id}` | 任务状态、进度、错误和完成后的 capture_id |
| GET | `/captures` | 分页列出成功批次 |
| GET | `/captures/{capture_id}` | 批次统计摘要 |
| GET | `/captures/{capture_id}/flows` | `ip`、`port`、`protocol`、`direction`、`start`、`end`、`limit`、`offset` |
| GET | `/captures/{capture_id}/traffic` | `start`、`end`、`direction`、`limit`、`offset` |

列表返回 `{items, total, limit, offset}`。方向值为 `inbound / outbound / unknown`，省略表示全部；协议值为 `TCP / UDP`。流按首包时间、记录 ID 排序，批次按导入时间倒序排列。错误统一返回 `{"error":{"code":"...","message":"..."}}`，参数错误另带 `details`。

命令行调用示例：

```powershell
curl.exe -F "file=@document/testdata/tcp-baseline.pcapng" -F "local_ips=172.18.19.4" http://127.0.0.1:8765/api/v1/imports
curl.exe http://127.0.0.1:8765/api/v1/captures
```

## 数据与配置

默认数据目录 `data/`（已排除版本控制）：`monitor.sqlite3` 保存任务、流和秒桶，`captures/` 保存以 UUID 命名的原始文件。数据目录由程序管理，请通过上传接口导入文件。备份时停止服务后复制整个数据目录即可。

| 环境变量 | 默认值 | 含义 |
| --- | --- | --- |
| `MONITOR_DATA_DIR` | 项目根目录下 `data` | 持久化目录 |
| `TSHARK_PATH` | 自动发现 | TShark 可执行文件绝对路径 |
| `MAX_UPLOAD_BYTES` | `134217728` | 单文件 128 MiB |
| `RAW_QUOTA_BYTES` | `1073741824` | 原包总配额 1 GiB |
| `RAW_RETENTION_DAYS` | `7` | 原包保留天数 |
| `ANALYSIS_TIMEOUT_SECONDS` | `300` | 单次后台解析最大秒数 |

启动时、每小时及上传前执行原包清理。过期原包被删除；配额不足时按导入时间从最早的已结束批次回收原包。解析中的文件受到保护，空间仍不足则返回 507。清理保留任务、流和时间桶，摘要的 `raw_available` 变为 `false`。当前没有 P0.5 的逐包索引。

后台单线程依次解析任务，SQLite 使用 WAL 模式；**每个数据目录只运行一个服务进程，Uvicorn 使用 `--workers 1`**。正常退出会等待已提交任务完成；异常退出后，启动时将未完成任务标为 `failed / IMPORT_INTERRUPTED`，用户可重新上传。TShark 缺失时健康检查为 degraded，历史汇总仍可查询，上传返回 503。

## Docker

```powershell
docker compose up --build -d
```

镜像包含前端、后端和 TShark，以普通用户运行；访问 `http://127.0.0.1:8765`。命名卷 `monitor-data` 保存数据库和原包，容器重建后继续保留。当前交付按本机访问配置，登录方案留待后续确定。

## 测试

```powershell
.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
.venv/Scripts/python.exe -m pytest -q
npm --prefix frontend run build
```

Python 测试调用真实 TShark，覆盖样例计数、双向聚合、IPv4 / IPv6、UDP、方向、原始帧长、补零、分页与时间边界、重复导入、失败原子性、解析超时、限额清理和重启持久化。没有安装 TShark 时验收测试会失败，避免误将跳过解析视为验收通过。

浏览器测试需要正在运行的服务与 Google Chrome：

```powershell
npm --prefix frontend run test:e2e
```

可用 `E2E_BASE_URL` 指向其他服务地址。浏览器测试会向目标服务导入一个真实样例批次；建议使用单独的 `MONITOR_DATA_DIR`。截图保存至 `artifacts/`，覆盖桌面与 390px 窄屏。

## 代码结构

```text
backend/core/analyzer.py   无存储依赖的 TShark 流式解析与聚合
backend/service.py         后台任务、事务入库、原包清理
backend/db.py              SQLite 表结构与连接
backend/main.py            FastAPI 接口与前端托管
frontend/src/              Vue 中文面板与交互曲线
tests/                     后端真实解析集成测试
frontend/e2e/              浏览器验收
```
