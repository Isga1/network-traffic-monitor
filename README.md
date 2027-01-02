# 基于 Python 和 Wireshark 的网络流量分析与异常检测系统

**P2.2.8** 已部署到测试节点，C 阶段实负载表现待观测。系统支持离线分析、持续采集、跨分段分析、WSS 主动连接、分层存储和字段与字节联动。Vue 3 + TypeScript 提供中文面板，Python + FastAPI 调用 dumpcap / TShark，各实例独立保存 SQLite 与原包。P2.4 已发布单文件版 **0.9.1**（[安装、迁移与验收](document/delivery/p24-delivery.md)），保留 P2.3 源码包（[原生安装与回滚说明](document/delivery/p23-delivery.md)），默认 SQLite schema **v14**。

**0.9.2 候选构建** 增加原生 Panel 回环安装、注册诊断、GeoIP 数据维护、独立的配置与数据备份操作。新建 OneFile 数据库使用 v15，现有库沿用其原结构。详见 [P2.4.2 安装与验收](document/delivery/p242-delivery.md)。

**OneFile 安装与运维** 使用 GitHub Release 下载 Panel／Agent 可执行文件。原生安装、更新和 `monitorctl` 管理分别提供入口，支持 IPv4／IPv6、低端口和中英文交互。见[安装、更新与管理](document/guides/onefile-installation.md)。

**持续采集过载保护** 支持切换到有界摘要，并在详细采集暂停时通过独立 Linux 网卡计数维持基础趋势。见[模式、覆盖和恢复策略](document/guides/adaptive-capture.md)。

**0.9.1** 修复迁移和重启后持续写入导致容量扫描反复失效的问题。L2 账本支持增量追赶，L2 分项和 L3 独立更新并保留最近一次成功统计。参见[容量校准、版本差异和验收](document/performance/p241-capacity.md)。

0.8.1 新增 Debian ARM64 的实机验收、DNF 和 Alpine OpenRC 安装路径。各系统的实测架构、安装前置条件和限制见[多系统兼容性记录](document/guides/p23-platforms.md)。

**P2.2.9** 在曲线上标记逐包、会话、完整或截断原包及聚合的保留区间。各分析页可展开查看实际统计范围。逐包索引可以先于会话回收，原包尚存时支持对小选区临时解析。小时级报文查询继续使用常驻逐包索引，先筛选再全局排序和分页。紧凑格式 **v15** 仅可显式离线转换，不在启动时迁移。参见[对照数据、回源限制和回滚步骤](document/delivery/p229-delivery.md)。

**P2.2.8** 将 L2 页面变化与分段发布原子记账，触顶后按近期写入量提前回收，区分采集停止、排空、覆盖缺口和工具丢包。[安全边界、长测与部署记录](document/delivery/p228-delivery.md)

**P2.2.7** 在后台刷新存储容量快照，提供清理任务进度并减少容量回收时的索引扫描。[P2.2.7 交付与性能基准](document/delivery/p227-delivery.md)

0.7.7 复用完整分段的统计，加速持续监控的 24 小时和 7 天查询。覆盖明细按需展开，曲线按窗口自动选择粒度。[P2.2.6 交付与性能基准](document/delivery/p226-delivery.md)

0.7.6 将持续监控历史与详细统计解耦，列表分别显示累计采集量与当前留存。 [同库基准与统计口径](document/performance/monitor-history-query-performance.md)

报文列表可以管理自定义着色规则。Panel 支持按本地 DB-IP Lite 数据补充国家／地区、ASN 和组织信息。配置、校验与数据文件更新见 [P2.2.5 交付](document/delivery/p225-delivery.md)。

离线导入支持多文件队列、容量估算、按层降级及原包回源。可用本机 IP 或 CIDR 判断方向。历史批次与报文列表支持跨页选择、导出和逐项结果，报文按协议与 TCP 标志提供默认着色。 [离线容量与分析模式](document/guides/offline-import-capacity.md) · [P2.2.4 交付](document/delivery/p224-delivery.md)

扫描与 TCP 状态规则跨分段形成异常事件，支持证据跳转与有界原包保护。 [P2.2.3 交付](document/delivery/p223-delivery.md)

统一分析按 IP 聚合，并提供节点级备注、信任标记和同一选区下钻。 [P2.2.2 交付](document/delivery/p222-delivery.md)

流量趋势选区可联动会话、报文、协议统计和告警。分析和历史列表支持后端排序与跳页。 [P2.2.1 交付与基准](document/delivery/p221-delivery.md)

文档导航：[文档索引](document/README.md)。需求依据：[开发工作表](document/plans/network-traffic-workplan.md)、[接口设计](document/api/network-traffic-backend-api.md)。交付记录：[P0](document/delivery/p0-delivery.md)、[P0.5](document/delivery/p05-delivery.md)、[P1](document/delivery/p1-delivery.md)。三期规则范围已确认采用 Web/API 管理每秒包数、字节数及包方向阈值；应用层请求聚合、邮件和 webhook 后续扩展。

P2.1.2 增加增量容量账本、有界待解析池和分段性能统计。统一工作区按数据版本后台刷新，固定历史窗口可手动查询。部署沿用版本化的 WSS 安装和更新流程。 [P2.1.2 交付与验收](document/delivery/p212-delivery.md) · [WSS 安装与运维](document/guides/p211-installation.md)

0.6.1 修复了持续监控低流量曲线：持久化真实采集覆盖，查询时为空闲和全空分段补零；待解析、真实中断与统计过期保持断线。参见 [修复说明](document/guides/continuous-traffic-coverage-fix.md)。旧版 Agent 需更新后才能记录新的覆盖证据，历史未知区间不推测补零。

此前 [P2.0](document/delivery/p20-delivery.md) 与 [P2.0.1](document/delivery/p201-delivery.md) 的图表、清理、自动匹配和 Hover 行为继续保留。

## 启动

环境：Python 3.10+、Node.js `^22.18.0 || >=24.12.0`、Wireshark / TShark。Windows 自动查找 `C:\Program Files\Wireshark\tshark.exe`，也支持 PATH 或环境变量 `TSHARK_PATH`。

在项目根目录运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start.ps1
```

首次运行会创建虚拟环境、安装缺失的后端依赖、安装并构建前端。访问 **http://127.0.0.1:8765**，接口文档位于 **http://127.0.0.1:8765/docs**。修改前端后使用 `-Rebuild`，更换端口使用 `-Port 8080`。按 Ctrl+C 停止服务。

首页将本地面板入口和采集节点分开。本地面板提供导入、历史批次与分析入口，后台「主题与外观」可隐藏该行。节点筛选仅统计已登记的采集节点。可按在线、离线和收藏筛选，点击星标置顶节点，按 `/` 或 `Ctrl+K` 搜索。打开卡片后，可在节点概览、持续监控、流量分析和历史批次之间切换。概览保留存储用量与流量趋势，点击最近记录直接查看该批次的分析。按 `[` 或 `]` 可切换节点。

右上角「后台管理」集中提供节点管理、告警规则、存储策略、离线导入、批次管理和主题设置。主题默认跟随系统，顶栏可直接切换亮色与暗夜，后台「主题与外观」可调整卡片尺寸、背景与动画。外观和收藏保存在当前浏览器中。首页、详情和后台沿用同一登录保护。

仅提供 API 时可运行 `scripts/dev/start.ps1 -NoWeb`，这会关闭前端托管并跳过前端构建，API 继续可用。

也可以手动运行（PowerShell）：

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
npm --prefix frontend ci
npm --prefix frontend run build
.venv/Scripts/python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8765 --workers 1
```

Linux 使用 `python3 -m venv .venv` 和 `.venv/bin/python`；通过系统包管理器安装 `tshark`。离线分析不需要实时抓包权限。

前端开发时分别启动后端和 `npm --prefix frontend run dev`，访问 Vite 输出的地址。Vite 将 `/api` 代理到 `127.0.0.1:8765`；后端使用其他端口时可通过 `VITE_API_TARGET`（如 `http://127.0.0.1:8080`）或 `MONITOR_PORT` 指定目标。生产构建由 FastAPI 同源托管。

## 部署与连接 Agent

单文件版 Panel 已内嵌双架构 Agent，按[单文件部署说明](document/delivery/p24-delivery.md)配置 HTTPS 后在节点管理中生成命令即可。以下构建步骤仅适用于源码版。

新 Linux 节点优先使用面板“节点管理”中的一键安装命令：先按 [部署说明](document/guides/p211-installation.md)配置面板管理员密码、HTTPS 和可访问的 `PANEL_PUBLIC_URL`，运行 `python scripts/legacy/build-agent-release.py` 构建发行文件，然后在页面生成并执行安装命令。Agent 自动登记并主动建立 WSS 连接，无需 Agent 入站端口、独立证书、回连地址或 SSH 转发。原包与数据库保存在 Agent 本机。持续监控可直接打开统一分析工作区，并配置重启、压力解除后的自动恢复。

面板通过 NodeGateway 查询 WSS 或 HTTP 节点，不需要节点 SSH 或抓包权限。已有 HTTP 节点可继续使用以下方式。Agent 需要 dumpcap、TShark 和本机抓包权限；Windows 使用 Npcap。

在每台 Agent 主机设置独立令牌，使用单独的数据目录：

```powershell
$env:AGENT_TOKEN = & .venv/Scripts/python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
powershell -ExecutionPolicy Bypass -File .\scripts\start-agent.ps1 -Port 8766
```

Agent 默认监听 `127.0.0.1:8766`，数据目录为 `agent-data/`；令牌须为 24–512 个无空格 ASCII 字符。所有 `/api/v1` 请求需要 `Authorization: Bearer <AGENT_TOKEN>`，Agent 的 `/docs` 支持 Bearer 授权。Web 页面由面板提供。更改端口、数据目录和监听地址可使用 `-Port`、`-DataDir`、`-BindAddress`。

面板“节点管理”中登记名称、管理地址与同一令牌，再点击节点选择网卡和预设。令牌不在 API 或页面中回显；更新节点时可留空以保留现有令牌。移除登记只移除面板配置，Agent 数据继续保留。

远程管理地址默认要求 HTTPS，证书使用系统信任链；私有 CA 可通过面板的 `NODE_CA_BUNDLE` 配置。可在 Agent 前使用 HTTPS 网关，或为 Uvicorn 配置 `--ssl-certfile` / `--ssl-keyfile`。面板不跟随节点重定向，也不继承环境 HTTP 代理。HTTP 仅默认允许明确的回环地址；需要调试管理网 HTTP 时须显式设置 `ALLOW_INSECURE_NODE_HTTP=1`。

本机 Agent 示例允许列表与预设：

```powershell
$env:CAPTURE_INTERFACES = '["\\Device\\NPF_Loopback"]'
$env:CAPTURE_PROFILES = '{"monitor-demo":"tcp port 8765"}'
powershell -ExecutionPolicy Bypass -File .\scripts\start-agent.ps1 -Port 8766
```

Linux 的回环设备通常为 `lo`；应使用 `/api/v1/capture/interfaces` 返回的实际设备名称。未配置允许列表时列出本机原生网卡，排除 extcap。BPF 由 Agent 预设映射，HTTP 请求不能提供任意 BPF、命令、PID 或文件路径。

采集状态为 `queued → capturing → analyzing → completed`，另有 `failed / cancelled`。同一 Agent 同时只接受一个采集或解析任务。`request_id` 必须是 UUID；同 ID 同参数返回原任务，参数变化或节点正忙返回 409。网页按节点分别保存未确认请求，响应超时和刷新后可用原请求重试。

排队任务可取消；运行中停止会先结束 Agent 自己创建的 dumpcap，再解析可用文件，成功时返回 `end_reason: stopped`。正在解析时不接受停止。原包、流、曲线、包索引与告警留在 Agent；采集完成前，公开结果接口不提供半成品。正常关闭 Agent 会停止采集并等待解析；重启后把中断任务标为 `failed / CAPTURE_INTERRUPTED`。

切换“数据来源”可查询对应节点的历史、流、曲线、包、字段、字节和告警。离线、超时、令牌错误或不兼容服务会分别提示，其他节点和面板本地接口继续独立工作。浏览器切换来源时会忽略旧节点的迟到响应。

## 阈值告警

“告警规则”按当前数据来源管理规则，支持创建、编辑、启停和删除。指标为 `packets_per_second` 或 `bytes_per_second`，方向为 `all / inbound / outbound / unknown`；阈值为正数，比较方式为 `gt / gte`，级别为 `warning / critical`。

新批次成功解析时，按当时启用的规则自动评估 1 秒 UTC 窗口，统计范围与秒级曲线相同。旧批次可在“阈值告警”页点击“按当前规则评估”，即使原包已清理也可使用保留的秒桶。每条告警记录规则 ID、名称、版本、指标、方向、阈值、观测值、窗口和批次。

规则修改会产生新版本，旧告警保留快照；删除规则不删除旧告警。同批次、同规则版本、同秒窗口重复评估不会重复新增。节点间的规则与告警独立保存，面板不会把一个节点的规则自动同步到其他节点。

## 批次清理与包分析工作区

在当前来源的“历史批次”中分别选择“清理原包”或“删除批次”。确认框显示来源、文件名、批次 ID 与影响范围。清理原包删除文件和逐包索引，保留流、秒桶、告警及已保存的协议统计；删除整个批次则级联删除全部分析结果与告警。采集任务的 request_id 和历史保留，结果标记为 `result_deleted`，重复启动原请求仍返回原任务。

正在导入、解析、采集、建立索引或被查询的批次返回 409。删除前先提交持久化清理记录；文件或数据库操作失败返回 503，历史中显示“清理待恢复”，可重复提交同一操作，服务启动和定期清理也会恢复。已完成的重复删除安全返回原结果，不删除其他批次。清理状态的查询不会返回未完成删除的正常分析结果。

包列表、协议树与 Hex 可独立滚动；拖动分隔条调整三者高度，桌面上还能调整协议树和 Hex 的宽度比例。分隔条可聚焦后用方向键调整，Home / End 到达边界；布局保存在当前浏览器，刷新后恢复。首页/末页按钮可直接定位边界页，末页少量记录仍保留列表工作区高度。

点击 Hex 或 ASCII 字节，会自动锁定可靠映射中覆盖范围最小的实际字段，展开祖先并仅在协议树内部定位；同范围优先具体字段，再比较树深和位精度，按协议树顺序提供稳定默认结果。定向字段优先于 `ip.addr`、`tcp.port` 等通用别名，协议容器不参与反选竞争。位字段的同等精度候选仍可快速切换；没有可靠匹配时清除旧字段，只锁定目标字节。

鼠标悬停在 Hex、ASCII 或协议树字段上，以琥珀色预览相应字段和完整字节范围；绿底表示此前锁定状态。Tooltip 显示字段名、协议标识、值、偏移、长度、位信息及同等精度候选，过长的值截断显示。鼠标移开后仅清除预览，恢复锁定状态。Hover 不发请求、不展开、不滚动、不翻页；从字节反选和切换候选也不会跳回字段起始页，明确点击协议树字段时才定位到对应 Hex 页。

位字段显示从所选范围最高位 0 开始的位索引。派生、重组、外部数据源或超出捕获范围的字段明确提示不可定位，不把其偏移当作真实字节映射。切换包、批次或节点会清除全部锁定和预览。字段索引在协议树加载时预处理，点击与 Hover 共用匹配逻辑，不在每次悬停时遍历整棵树。

## 协议分布与 Top N

分析页新增“协议分布与 Top N”，默认 Top 10、按原始帧字节数排序，可切换包数和 Top 5 / 20 / 50。协议分布、远端主机与端口均支持**饼图和柱状图**、图例开关、缩放、平移及 PNG / CSV 导出；柱状图还支持轴滑块和 Ctrl＋滚轮，窄屏可开启纵向滚动。精确计数表提供键盘可访问的数据入口，CSV 包含来源、完整批次 ID、筛选条件和两种计数。

互斥分类优先级已确认：**DNS → HTTP → QUIC → TLS → TCP → UDP → ICMP → ARP → 其他／未知**。mDNS 归 DNS，HTTP/2、HTTP/3 归 HTTP，SSL 归 TLS，ICMPv6 归 ICMP；每个捕获帧只计一次，包含未纳入流统计的帧。仅根据实际解码层分类，不用端口推测 HTTPS。未知与其他类别即使为零也保留在图例和数据表中。单独的“协议层级统计（非互斥）”逐层计数，不能将各层相加作为总量。

远端排行只统计**恰有一端匹配本机 IP 或本地网段**的包，远端端口区分 TCP 和 UDP。未指定本机地址、两端均匹配或均不匹配的包计入未归属数。Top N 外的已归属流量显示为“其余远端”，便于对账。

如果协议图有数据、远端排行为空，可在两张排行图上方输入采集时的本机 IPv4 或 IPv6，点击「临时重算」。节点采集也可先点「填入当前网卡 IP」，核对地址在采集后是否变化。重算仅对当前统计范围内仍保留逐包索引的报文生效，方向筛选使用重新判定的方向。点击「恢复原统计」即可回到采集时的记录。原始报文、历史汇总、其他分析页和监控配置均保持不变。

支持 IP、端口、解码协议、包方向和时间范围筛选。新批次的整批分布在解析成功事务内持久化，原包清理后仍可查看；筛选需要逐包索引，已清理时给出明确提示。旧批次有完整索引时可补建；此前已失去原包及索引且没有保存分布的批次，不会从流表伪造应用协议分布。

图标使用本地打包的 [Lucide Vue 包](https://lucide.dev/guide/vue/getting-started)，图表按 [ECharts 模块方式](https://echarts.apache.org/handbook/en/basics/import/)打包并在打开统计页时加载；页面不访问在线图标或图表 CDN。

## 使用与验收

1. 在首页或「后台管理」的「离线导入」中点击「导入抓包文件」，选择 `document/testdata/tcp-baseline.pcapng`。
2. 本机 IP 可填 `172.18.19.4`，用于识别包的入站和出站方向；来源标签可自定义。
3. 上传返回后，后台经过 `queued → analyzing → completed`，页面自动打开结果。任务页可查看失败原因与已读取包数。
4. 样例应显示 **1,379 包、36 组双向会话、597,372 字节**，覆盖 60 个 UTC 秒桶。全部包均纳入统计。
5. 可按 IP、端口、TCP / UDP、会话发起方向筛选，按时间范围查询；曲线支持包方向筛选、字节 / 包数切换、悬停及左右键查看秒级数据。
6. 停止并重新启动服务，在历史批次中仍可查询相同结果。同一个文件重复导入会建立独立批次。
7. 切换“数据包浏览”，按时间、IP、端口、协议、包方向和会话 ID 筛选。也可以从双向会话列表点击“查看包”，自动带入该会话。
8. 点击包序号查看协议树及 Hex / ASCII。点击协议字段会高亮对应捕获字节，必要时自动跳转字节页；帧长和实际捕获长度分别展示，截断包不会补齐缺失字节。

页面使用浏览器本地时区展示时间，API 使用 UTC RFC 3339。所有查询范围均为 `[start, end)`。曲线的时间参数须对齐整秒，默认每页 3,600 秒，最多 10,000 秒；仅在该批次首末包覆盖范围内补零。

## 统计口径

- 支持 TShark 可完整提取端点的 IPv4 / IPv6 TCP、UDP；隧道包使用最内层 IP 及其传输层端点。其他包计入总包数，另行报告未纳入统计包数。
- 所有字节数均为原始帧长 `frame.len`，不使用实际捕获长度或 TCP 负载长度。流与曲线采用相同的统计范围。
- 对 `(IP, port)` 端点按 IP 版本、IP 数值、端口排序，协议 + 有序端点对构成批次内双向五元组。同一五元组的多次建连可合并。
- 会话方向由 TCP SYN（ACK 未置位）的发起端与本机 IP 判定。未捕获握手、发起端冲突、UDP 等情形为未知。SYN 重传不产生额外会话。
- 包方向单独判定：外部 → 本机为入站，本机 → 外部为出站；两端均匹配、均不匹配或未指定本机 IP 时为未知。入站会话的响应包可以属于出站。
- 流的时间筛选选择与查询区间重叠的聚合记录，记录中的计数仍为整条流的累计值；曲线返回所选秒桶的计数。
- 非成功批次不出现在结果查询中。流、时间桶与成功状态在同一个 SQLite 事务内提交；异常文件即使已读出部分包，也不会留下可见的半成品结果。
- 包列表包含全部帧，包括 ARP 等未纳入流统计的包；包序号是原文件中从 1 开始的帧编号，按帧序号稳定排序。包的 IP 和端口与流分析共用最内层 IP / 传输层端点口径。
- 包协议筛选匹配 TShark 解码层或显示协议名。例如 `TCP` 包含同时解码为 TCP 和 TLS 的帧，`TLS` 只选择实际识别到 TLS 的帧，不按端口推测协议。协议树保留重复字段和层级。
- 包时间查询支持带时区的 RFC 3339 字符串，最多 9 位小数；内部以整数秒和纳秒分别保存，避免浮点舍入跨秒。`timestamp_epoch` 以字符串返回，保留精度。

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
| GET | `/captures/{capture_id}/packets` | `start`、`end`、`flow_id`、`ip`、`port`、`protocol`、`direction`、`limit`、`offset`；默认每页 50，最多 200 |
| GET | `/captures/{capture_id}/packets/{packet_id}` | 包摘要、原始帧长、捕获长度，以及包含字段名称、显示值、原始值、偏移、长度和子节点的协议树 |
| GET | `/captures/{capture_id}/packets/{packet_id}/bytes` | `application/octet-stream`，返回实际捕获字节；`X-Frame-Length` / `X-Captured-Length` 响应头说明两种长度 |
| DELETE | `/captures/{capture_id}/raw` | 清理原包与逐包索引，保留汇总和告警；重复安全 |
| DELETE | `/captures/{capture_id}` | 删除整个批次及告警；重复安全，任务历史标记结果已删除 |
| GET | `/captures/{capture_id}/insights`、`/analysis/monitors/{job_id}/insights` | `metric=bytes/packets`、`top_n=1..50`，支持 `ip/port/protocol/direction/start/end`。可选 `temporary_local_ips` 接受逗号分隔的 1–64 个本机 IP，仅在本次查询重算方向和远端排行 |
| GET / POST | `/alert-rules` | 列出或创建当前实例的阈值规则 |
| PUT / DELETE | `/alert-rules/{rule_id}` | 全量更新、启停或删除规则 |
| GET | `/captures/{capture_id}/alerts` | 分页只读查询历史告警 |
| POST | `/captures/{capture_id}/alerts/evaluate` | 按当前启用规则评估历史秒桶 |
| GET / POST | `/nodes` | 面板：检查节点状态或登记节点 |
| PUT / DELETE | `/nodes/{node_id}` | 面板：更新节点配置或移除登记 |
| GET | `/nodes/{node_id}/health` | 面板：查询节点工具、解析及采集就绪状态 |
| GET | `/capture/interfaces` | Agent：允许的网卡、预设和采集限额 |
| GET / POST | `/capture/jobs` | Agent：分页列出或创建持久化采集任务 |
| GET | `/capture/jobs/{job_id}` | Agent：任务状态与成功结果 ID |
| POST | `/capture/jobs/{job_id}/stop` | Agent：取消排队任务或请求停止采集 |

面板的节点代理将 Agent 路径加上 `/nodes/{node_id}`，例如 `/nodes/{node_id}/capture/jobs`、`/nodes/{node_id}/captures/{capture_id}/packets/1/bytes` 和 `/nodes/{node_id}/alert-rules`。面板只向已登记节点转发固定资源路径，先验证服务为兼容 Agent。

列表返回 `{items, total, limit, offset}`。方向值为 `inbound / outbound / unknown`，省略表示全部；协议值为 `TCP / UDP`。流按首包时间、记录 ID 排序，批次按导入时间倒序排列。错误统一返回 `{"error":{"code":"...","message":"..."}}`，参数错误另带 `details`。

包查询的 `protocol` 还可使用 `TLS / HTTP / DNS / QUIC / ARP / ICMP / ICMPV6` 或其他解码层名称。`flow_id` 必须属于当前批次。原包不可用时字段/字节查询返回 **410 / RAW_CAPTURE_EXPIRED**；包列表在自动原包回收后仍可查询，直到元数据到期或被显式清理。历史索引尚在建立时返回 **409 / PACKET_INDEX_NOT_READY**。协议树基于 [TShark PDML 输出](https://www.wireshark.org/docs/man-pages/tshark.html)，字节来自 TShark 的 `frame_raw`。

命令行调用示例：

```powershell
curl.exe -F "file=@document/testdata/tcp-baseline.pcapng" -F "local_ips=172.18.19.4" http://127.0.0.1:8765/api/v1/imports
curl.exe http://127.0.0.1:8765/api/v1/captures
```

## 数据与配置

面板默认数据目录 `data/`，Agent 默认 `agent-data/`（均已排除版本控制）。`monitor.sqlite3` 保存任务、流、秒桶、逐包索引、规则与告警，面板另保存节点地址和访问令牌；`captures/` 保存以 UUID 命名的原包。请通过上传或采集接口导入文件。备份时停止服务后复制整个数据目录，并按服务账户权限保护目录与备份。

| 环境变量 | 默认值 | 含义 |
| --- | --- | --- |
| `MONITOR_DATA_DIR` | 面板 `data` / Agent `agent-data` | 独立持久化目录 |
| `TSHARK_PATH` | 自动发现 | TShark 可执行文件绝对路径 |
| `MAX_UPLOAD_BYTES` | `134217728` | 单文件 128 MiB |
| `RAW_QUOTA_BYTES` | `2147483648` | 首次初始化的原包配额 2 GiB，上限 5 GiB；之后以持久化 Web/API 策略为准 |
| `RAW_RETENTION_DAYS` | `7` | 兼容旧配置；P2.1 分层保留由存储策略管理 |
| `ANALYSIS_TIMEOUT_SECONDS` | `300` | 单次后台解析最大秒数 |
| `PACKET_QUERY_TIMEOUT_SECONDS` | `30` | 单包详情或字节的 TShark 查询最大秒数 |
| `MONITOR_MODE` | `panel` | `panel / agent`，Agent 须配置独立令牌 |
| `AGENT_TOKEN` | 无 | Agent 必填；不在配置查询中回显 |
| `DUMPCAP_PATH` | 自动发现 | dumpcap 可执行文件路径 |
| `CAPTURE_INTERFACES` | `[]` | 原生网卡允许列表，JSON 数组 |
| `CAPTURE_PROFILES` | all、tcp、https-baseline、dns | 名称到 BPF 的 JSON 对象 |
| `CAPTURE_MAX_SECONDS` | `60` | 单次采集最大秒数 |
| `CAPTURE_MAX_BYTES` | `134217728` | 单次采集文件容量上限 |
| `NODE_TIMEOUT_SECONDS` | `3` | 节点探测与写操作超时 |
| `NODE_QUERY_TIMEOUT_SECONDS` | `45` | 节点结果查询超时 |
| `NODE_CA_BUNDLE` | 系统信任链 | 面板信任的私有 CA 文件 |
| `ALLOW_INSECURE_NODE_HTTP` | `0` | 显式允许非回环管理网 HTTP |
| `MONITOR_NO_WEB` | `0` | 面板关闭前端托管，保留 API |
| `MONITOR_SEGMENT_SECONDS` | `10` | 持续采集轮转秒数，0.1–10 |
| `MONITOR_SEGMENT_BYTES` | `16777216` | 每槽最大预算，128 KiB–16 MiB |
| `MONITOR_QUEUE_SIZE` | `4` | 等待解析的分段数量，1–8 项，另有一个解析中的分段。dumpcap 环形槽位为队列容量加 3 |
| `NODE_HEALTH_INTERVAL_SECONDS` | `15` | Panel 后台健康检查间隔，1–300 秒 |

启动时、每 10 秒、轮转时及上传前检查存储。默认 L0 完整原包 24 小时，L1 每包前 256 B 保留 7 天，L2 包元数据/流保留 30 天且另受容量限制，L3 秒/分/小时聚合分别为 7/30/365 天。时间为受配额与水位约束的软目标。异常关联段优先保留，仍计入原包硬配额。

磁盘清理线取卷容量的 15% 与 256 MiB 中的较大值。预留采集、上传或转换空间后仍需满足清理线。自动恢复线至少为卷容量的 18%，并在清理线上方留出一轮采集预算（环形槽位加一个交接段，最少 64 MiB）。例如默认参数下，5 GiB 卷的清理线为 768 MiB，恢复线约为 922 MiB。开启压力自动恢复后，尾段排空的任务会分批清理符合条件的旧原包，直至满足恢复线和原包预算。连续两次通过全部检查才恢复采集。存储策略页面显示各节点的实际阈值。

在支持 `dbstat` 的节点上，若 SQLite 文件跨过 1 GiB 导致 L2 精确计量临时降级，后台会重新核算表和索引页。校准期间保守上界仍限制写入。提前回收和压力恢复回收等精确计量恢复后才可删除未到期的 L2 数据。回收得到的 SQLite 空闲页可复用，数据库文件大小可能保持不变。

自动回收原包保留未到期的逐包元数据；字段/字节读取在原包不可用时返回 410。手动“清理原包”仍删除原包及逐包索引，保留会话、汇总和告警。元数据优先按 SQLite 表及索引页面计量；缺少 `dbstat` 的 SQLite 构建改用整库活跃页面的保守上界，API 与页面明确标识，L2/L3 上界不可相加。数据库空闲页可复用，主文件与 WAL 另占磁盘；磁盘水位统计整个数据目录所在卷。

升级时自动迁移 SQLite 至 v8，根据现有原包资产与预留初始化容量账本，并增加保留索引与监控数据版本。旧批次保留 capture_id、flow_id 和原有统计；仍可为有原包的旧批次补建包索引。历史 TCP Flags 未补取时为 null。`packet_index_status`、`packet_index_error` 与 `removal_pending / removal_mode` 继续说明索引和显式清理状态。

新导入的包索引以每批 500 行暂存在临时 SQLite 文件中，成功后与流、时间桶和状态一起事务提交，避免将全部包留在 Python 内存；失败时清理暂存文件。详情与字节按需从原包读取，每个服务最多并发两个 TShark 包查询，单次输出上限 16 MiB，不额外保存原始字节副本。快速切换包遇到查询繁忙时，页面会在总超时内最多重试 4 次；切换选包会取消等待。

后台共享单线程解析器，SQLite 使用 WAL 模式。**每个数据目录只运行一个服务进程，Uvicorn 使用 `--workers 1`**。离线导入异常退出后标记 `IMPORT_INTERRUPTED`。持续任务标记 `interrupted`，启动时重放已落盘分段，并按任务的恢复策略决定是否恢复采集。TShark 缺失时健康检查为 degraded，历史汇总仍可查询，上传返回 503。

采集开始前按上限预留原包配额，并与上传共用容量核算。dumpcap 同时设置时长、文件大小和 snaplen 限制；为最后一个帧和文件元数据保留余量，实际大小可能略小于配置上限。文件关闭后再交给共享分析管线。停止接口只操作内存中 Agent 自己持有的进程对象，重启恢复不按历史 PID 杀进程。

## Docker

本地从源码构建需要 BuildKit 和 amd64、arm64 两种架构的执行支持。可使用 Docker Desktop 或已配置 binfmt 的 Linux 构建机。首次启动前在 Bash 中执行以下命令，设置至少 12 个字符的管理员密码。

```bash
docker compose build
(
  set -eu
  read -rs -p 'Admin password: ' pw
  echo
  read -rs -p 'Confirm password: ' confirm
  echo
  [[ "$pw" == "$confirm" && ${#pw} -ge 12 && ${#pw} -le 1024 ]] || exit 1
  printf '%s' "$pw" | docker compose run --rm -T --no-deps --entrypoint sh panel -ec 'umask 077; set -C; cat > /app/data/admin-password'
) && docker compose up -d
```

镜像包含前端、后端、TShark 和 Agent 发行文件，以普通用户运行；访问 `http://127.0.0.1:8765` 后登录。命名卷 `monitor-data` 保存数据库、密码文件和原包。对外部署需另行配置 HTTPS，并设置环境变量 `PANEL_PUBLIC_URL`；健康检查使用公开的认证状态接口。已有卷会保留密码，首次初始化命令拒绝覆盖已有文件。

## 测试

```powershell
.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
.venv/Scripts/python.exe -m pytest -q
npm --prefix frontend run build
```

Python 测试调用真实 TShark，覆盖样例计数、双向聚合、IPv4 / IPv6、UDP、方向、原始帧长、补零、分页与时间边界、重复导入、失败原子性、解析超时、限额清理、包列表与会话映射、协议树重复字段、字节逐项比对、纳秒筛选、旧库迁移和独立进程重启后的包查询。没有安装 TShark 时验收测试会失败，避免误将跳过解析视为验收通过。

三期新增规则版本、重复评估、原包过期后的告警、Agent 令牌、幂等与任务冲突、配额预留、进程失败、恢复和多节点代理隔离测试。真实回环采集测试默认不启用；具备 dumpcap 权限时运行：

```powershell
$env:RUN_LIVE_CAPTURE_TESTS = '1'
.venv/Scripts/python.exe -m pytest -q
```

该用例只向本机测试端口发送自建 UDP 数据，并分别验证按时结束与手动停止。

P2.0 新增删除占用与恢复、数据库级联、字段可靠映射、位字段、协议分类及端点统计测试。TShark 调用性能可通过 `.venv/Scripts/python.exe scripts/benchmarks/benchmark-packets.py` 复现，默认生成临时 10 万包文件并分别读取首末包，结果写入 `artifacts/p20-packet-benchmark.json`。本期保留并发与输出限制，缓存和分段索引优化仍按 P2.2 推进。

P2.0.1 的匹配规则测试使用 Node 内置测试器：`npm --prefix frontend run test:unit`。覆盖定向字段、别名、嵌套范围、位歧义、无映射和跨页边界，并验证重复查询不再读取协议树子节点。浏览器新增真实样例自动定位、三向预览、不触发请求与滚动、跨页反选、无映射回退及跨节点状态清理；已有 P2.0 用例已改为验证默认自动选中。

浏览器测试需要正在运行的服务与 Google Chrome：

```powershell
npm --prefix frontend run test:e2e
```

可用 `E2E_BASE_URL` 指向其他服务地址。浏览器测试会向目标服务导入真实样例批次；建议使用单独的 `MONITOR_DATA_DIR`。截图保存至 `artifacts/`，覆盖概览和包浏览的桌面与 390px 窄屏。

P1 浏览器测试需要两个独立本机 Agent。通过 `P1_AGENT_CONFIG` 指定本机 JSON 配置文件，结构为 `{"agents":[{"name":"Agent A","url":"http://127.0.0.1:8766","token":"独立令牌","interface":"回环网卡名"}, ...]}`。当前工作区已生成忽略版本控制的 `artifacts/p1-local-agents.json`；两个实例仅允许回环网卡，预设 `monitor-demo` 仅采集 `tcp port 8765`，最大 15 秒、2 MiB，分别使用独立数据目录。Agent A 预置指定样例，Agent B 用于真实采集。没有此配置时仅跳过 P1 浏览器组。

## 代码结构

```text
backend/main.py                      应用装配、中间件、异常处理与前端托管
backend/system.py                    运行环境与健康检查接口
backend/config.py, models.py         配置、查询模型等独立基础模块
backend/ingest/                      导入任务编排、地址归属与告警
  api.py                            离线导入接口与上传大小限制
  service.py, offline_import.py     导入任务编排与离线解析
  alerts.py, local_addresses.py     告警规则与评估、采集地址归属
  flow_queries.py                   基于包的流统计与会话查询接口
backend/auth/                        鉴权与出站客户端
  agent.py, panel.py, client.py     Agent 令牌、面板会话与客户端 TLS/标识
backend/geo/                         GeoIP 模块
  geoip.py, update.py               MMDB 富化与数据集更新
backend/exports/                     导出模块
  __init__.py, pcap.py              受控归档与 PCAPNG 帧复制
backend/core/                        共享分析核心
  analyzer.py                       无存储依赖的 TShark 流式解析与聚合
  dissection.py                     单包协议树与原始字节的按需查询
  pcap.py                           保留 PCAP/PCAPNG 的有界读写与压缩
backend/monitor/                     实时采集与持续监控子系统
  capture.py, capture_api.py        Agent 原生网卡与 dumpcap 进程生命周期、任务接口
  monitor.py, api.py                持续监控任务管理与接口
  ring.py, coverage.py              循环抓包、进程收尾与覆盖范围
  segments.py, recovery.py          分段处理与发布、故障恢复与重放
  stats.py, summary.py, retention.py 窗口统计、摘要与留存证据
  adaptive_capture.py, counters.py  自适应分段策略与网卡计数器
backend/storage/                     持久化子系统
  db.py, sqlite_writer.py           SQLite 连接、读快照、单写者与中断恢复
  migrations/                       SQLite 建库与升级
    runner.py, schema.py            启动时迁移顺序、基础表与版本定义
    upgrades.py, indexes.py         旧库补列、历史数据回填、索引与触发器
    accounting.py, v15.py           容量计量、版本 15 紧凑表与离线副本转换
  storage.py, policy.py, api.py     存储管理器、配额策略与管理接口
  assets.py, publication.py         原包转换与回收、流量汇总与告警保护
  capacity.py, metadata.py          SQLite 容量核算、元数据写入预算与水位
  status.py                         容量快照与存储状态
  maintenance.py, retention.py      维护任务、元数据清理与分层留存
  compact.py, compact_codec.py      紧凑格式读写与包字段编解码
  removal.py                        删除意图与清理
backend/detection/                   异常检测子系统
  api.py, engine.py                 规则接口、后台评估与事件记录
  features.py, logic.py, policy.py  特征胶囊、判定逻辑与策略模型
backend/packets/                     包级查询子系统
  api.py, coloring.py               包级筛选、详情、原始字节与着色规则
  index.py, insights.py, replay.py  逐包索引、协议分布与历史回放
backend/analysis/                    跨窗口查询与分析子系统
  query.py, workspace.py            分析查询缓存与工作区范围
  ip.py, book.py, history.py        端点统计、IP 标注与历史查询
  traffic.py                        批次流量聚合查询接口
backend/nodes/                       节点管理子系统
  gateway.py, enrollment.py         节点登记、探测、代理与注册凭据
  link.py, releases.py              出站链路 RPC 与版本发布管理
frontend/src/                        Vue 3 + Tailwind CSS v4 Glassmorphism 面板
  router/                            路由与页面元信息
  stores/workspace.ts, workspace/    组合 Pinia 工作区状态，按来源、批次、上传和分析等业务拆分
  views/                             节点状态页和按路由拆分的后台页面
  components/status/                 节点卡片、详情与趋势图
  components/layout/                 侧边栏、顶栏与登录外壳
  components/analysis/               流量分析、曲线、IP、协议与告警组件
  components/packets/                包列表、协议树、Hex 与着色组件
  components/monitor/, nodes/, rules/, storage/, capture/  各业务领域组件
  components/ui/                     shadcn-vue 风格基础组件（Button、Card、Badge、Alert、Skeleton 等）
  components/states/                 统一加载态与错误态
  api/client.ts                      HTTP 请求、错误处理、超时与查询参数序列化
  api/                               按业务组织的节点、采集、监控、分析、规则和存储等请求
  types/                             请求、响应与业务数据类型
  utils/analysis/, utils/packets/    时间窗口、地址归属、离线分析、字段定位与着色
  utils/                             数值与时间格式化、状态文案、文件导出和主题工具
  composables/                       轮询、分页、排序与异步请求复用逻辑
scripts/                             部署、构建、校验与性能诊断工具
  install.sh, update.sh, monitorctl  在线安装/升级入口与控制命令
  lib/                               shell 部署库
  deploy/                            systemd/OpenRC 单元、环境示例与部署辅助脚本
  legacy/                            历史 tar.gz 发行包安装器与构建脚本
  build/                             OneFile 原生构建入口
  verify/                            原生、发行版与二进制校验脚本
  benchmarks/                        容量、查询、存储与回放基准脚本
  tools/                             运维辅助工具（GeoIP 数据集导入）
  dev/                               本地开发启动脚本
tests/                               后端真实解析集成测试
frontend/tests/                      前端请求和业务工具单元测试
frontend/e2e/                        浏览器验收
```
