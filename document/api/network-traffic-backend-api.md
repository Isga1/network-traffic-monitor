# 网络流量分析系统后端接口设计

本稿配合现有开发工作表使用。架构沿用已经讨论的「中心面板 + 节点 Agent」。下文的 `/api/v1` 前缀、字段名和状态枚举是建议契约。项目已有接口时，可保留命名习惯并实现相同语义。

## 服务职责与数据位置

| 组件 | 职责 | 数据 |
|---|---|---|
| 面板后端 `panel` | 提供 Web 和 CLI 使用的 API，管理已登记节点，转发远程抓包任务与查询，处理手工上传的 PCAP | 本地导入任务、抓包结果、SQLite、节点配置和限额保留的 PCAP |
| 节点后端 `agent` | 自检抓包工具，管理本机 `dumpcap` 子进程，调用 TShark 解析，提供本机结果查询 | 本地抓包任务、SQLite 和限额保留的 PCAP |
| 共用分析模块 | 逐帧读取解析字段、归并双向流、生成秒级统计，后续复用异常规则 | 作为 Python 模块在面板和 Agent 内使用，由调用方写入自己的存储 |
| Web 与 CLI | 调用统一接口创建任务并查看结果 | CLI 和 Web 使用同一套授权与统计规则 |

手工上传默认交给面板，上传时可附上来源标签和抓包时的本机 IP。远程抓包由指定节点处理，面板按节点 ID 转发查询。节点离线时显示该节点暂不可查，面板本地导入和其他可达节点照常工作。优先部署方式为 Docker 运行面板、裸机运行 Agent；两者分别部署，共用分析代码。

## 交付阶段

以下阶段按交付顺序划分。P0 及 P0.5 聚焦离线导入；P1 再扩展到远程采集、多节点查询和阈值告警。技术栈、容量基线、节点令牌和部署形态遵循 `network-traffic-workplan.md` 的“项目与交付约定”。用户登录方案、应用层统计范围及 Web/CLI 的阶段细节仍待确认。

| 阶段 | 交付内容 |
|---|---|
| P0 | 离线 PCAP/PCAPNG 上传、导入状态、历史批次、双向流筛选和秒级曲线。用 `document/testdata/tcp-baseline.pcapng` 验收 1,379 个包、36 组双向五元组，并验证重启后仍能查询。 |
| P0.5 | 对已解析完成的离线导入提供包列表、协议字段和 Hex 查询。 |
| P1 | 远程采集、多节点查询和阈值告警；节点抓包完成后复用 P0.5 包查询能力。抓包进行中只展示任务状态。 |

## P0　面板离线导入与结果查询

以下路径省略统一前缀 `/api/v1`。

| 方法 | 路径 | 请求与响应 |
|---|---|---|
| POST | `/imports` | `multipart/form-data`，必填 `file`，可选 `local_ips`（可重复字段）和 `source_label`。保存文件并返回 `202`、`import_id` 和初始状态。 |
| GET | `/imports/{import_id}` | 查任务进度。成功时返回 `capture_id`，失败时返回可读错误。 |
| GET | `/captures` | 分页返回已完成的本地抓包记录。 |
| GET | `/captures/{capture_id}` | 返回名称、来源、首末包时间、总包数和纳入统计的包数等摘要。 |
| GET | `/captures/{capture_id}/flows` | 按 `ip`、`port`、`protocol`、`direction` 筛选双向流，支持分页。 |
| GET | `/captures/{capture_id}/traffic` | 按 `start`、`end` 和 `direction` 查询逐秒包数与字节数。 |

导入状态依次为 `queued → analyzing → completed`，出错进入 `failed`。文件保存后在后台解析，流和时间窗与成功状态一起提交。失败时，接口可以查到错误，历史结果列表里不会出现该次导入的半成品。

## P0.5　离线包级查询

仅针对已成功解析的本地离线导入。包列表提供分页和现有约定中的时间、会话、IP、端口、协议筛选；包详情提供协议字段、帧长和实际捕获长度；字节接口提供 Hex/ASCII 所需的实际捕获字节。逐包索引与原始 PCAP 同期保留；原始文件过期清理时，删除对应逐包索引，但保留流、时间窗等汇总数据。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/captures/{capture_id}/packets` | 分页包列表，可按时间范围、会话、IP、端口和协议筛选。 |
| GET | `/captures/{capture_id}/packets/{packet_id}` | 单包协议字段、帧长和实际捕获长度。 |
| GET | `/captures/{capture_id}/packets/{packet_id}/bytes` | 实际捕获的字节，供页面渲染 Hex 和 ASCII。 |

## P1　远程采集、多节点查询与阈值告警

| 方法 | 面板路径 | Agent 路径或处理方式 |
|---|---|---|
| GET | `/nodes` | 面板返回已登记节点及可达状态 |
| POST | `/nodes` | 管理员登记名称、管理地址和节点凭据，面板保管凭据 |
| GET | `/nodes/{node_id}/health` | `/health`，返回工具版本、解析就绪和抓包就绪等状态 |
| GET | `/nodes/{node_id}/capture/interfaces` | `/capture/interfaces`，返回节点允许抓包的网卡 |
| POST | `/nodes/{node_id}/capture/jobs` | `/capture/jobs`，创建抓包任务 |
| GET | `/nodes/{node_id}/capture/jobs/{job_id}` | `/capture/jobs/{job_id}`，查询任务状态和结果 ID |
| POST | `/nodes/{node_id}/capture/jobs/{job_id}/stop` | `/capture/jobs/{job_id}/stop`，请求提前结束 |
| GET | `/nodes/{node_id}/captures` | `/captures`，列出该节点的抓包历史 |
| GET | `/nodes/{node_id}/captures/{capture_id}` | `/captures/{capture_id}`，查节点结果摘要 |
| GET | `/nodes/{node_id}/captures/{capture_id}/flows` | `/captures/{capture_id}/flows`，与本地流查询共用响应结构 |
| GET | `/nodes/{node_id}/captures/{capture_id}/traffic` | `/captures/{capture_id}/traffic`，与本地曲线查询共用响应结构 |
| GET | `/nodes/{node_id}/captures/{capture_id}/packets` | 已完成节点抓包的分页包列表，复用 P0.5 查询条件和响应结构 |
| GET | `/nodes/{node_id}/captures/{capture_id}/packets/{packet_id}` | 节点抓包的单包协议字段、帧长和实际捕获长度 |
| GET | `/nodes/{node_id}/captures/{capture_id}/packets/{packet_id}/bytes` | 节点抓包的实际捕获字节，供页面渲染 Hex 和 ASCII |

P1 中已完成的节点抓包复用 P0.5 的包列表、协议字段和 Hex 查询语义，并由 `node_id` 与 `capture_id` 确定数据归属。节点抓包尚未完成时只返回任务状态，不提供该批次的包级查询。用户已确认本期采用 Web/API 管理基础流量阈值，应用层请求聚合和通知渠道留待后续扩展。阈值告警关联规则版本、触发时间窗、阈值、观测值和批次。

### P1 已实现的规则管理契约

以下路径由面板和 Agent 分别操作各自的数据库；面板操作远程节点时，加上 `/nodes/{node_id}` 前缀。节点间不自动同步规则。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET / POST | `/alert-rules` | 列出或创建规则，创建返回 201 |
| PUT / DELETE | `/alert-rules/{rule_id}` | 全量更新、启停或删除规则 |
| GET | `/captures/{capture_id}/alerts` | 按窗口倒序分页查询历史快照 |
| POST | `/captures/{capture_id}/alerts/evaluate` | 使用当前启用规则评估已保存的秒桶，返回本次新增数和累计数 |

规则请求包含 `name`、`metric`（`packets_per_second / bytes_per_second`）、`direction`（`all / inbound / outbound / unknown`）、`comparison`（`gt / gte`）、正数 `threshold`、`severity`（`warning / critical`）和 `enabled`。修改规则递增 `revision`。新批次自动评估，历史批次可以手动评估；同批次、规则版本和 UTC 秒窗口设置唯一约束。告警保存不可变规则快照，删除规则或清理原包不删除已有告警。

面板根据已登记的节点 ID 选定目的地址，使用节点专属凭据调用 Agent 的固定路由。抓包由 Agent 本地执行，面板无需节点的 SSH 权限。浏览器和 CLI 默认操作面板 API。CLI 可在有节点访问权限和凭据时直接调用 Agent。第一版优先使用可互通的管理网络和 HTTPS。节点只能主动连出时，可后续增加领任务通道。那时还需为历史查询单独提供回程通道，单靠领取任务的轮询接口无法直接转发查询。

### 启动、停止与异常处理

示例请求体

```json
{
  "request_id": "b00f4fcb-af1b-4812-bace-e180d4f4d27a",
  "interface": "eth0",
  "profile": "https-baseline",
  "duration_seconds": 60
}
```

- `interface` 从节点许可的网卡里选择。`profile` 由节点映射为预设 BPF，例如 `tcp and port 443`。节点限定时长和输出大小，自行生成文件路径，并以固定的可执行文件和参数数组调用 `dumpcap`。
- 每个节点第一版只允许一个等待或进行中的抓包任务。同一节点和同一 `request_id` 的相同请求返回原任务。复用 ID 却更改参数，或者发起不同任务但节点正忙，返回 `409`。同一次页面操作重试时复用原 ID。
- 正常状态为 `queued → capturing → analyzing → completed`。停止正在抓包的任务时，Agent 先结束自己管理的子进程并等待文件关闭。已有可解析文件时照常入库，成功响应带 `end_reason: "stopped"`。任务还在排队时可以取消，状态为 `cancelled`。异常退出进入 `failed`。
- 任务成功时带 `capture_id`。第一版一次任务对应一个抓包批次。以后需要边抓边出图时，可在同一任务下按片段提交结果，另行定义片段查询和进度。
- 面板收到节点连接失败或超时，分别返回可辨认的节点不可用或超时错误。页面保留节点和任务 ID，后续可重新查状态。曾经启动的任务不会因为面板的一次请求超时被判定为失败。

## 查询字段与错误口径

| 项目 | 约定 |
|---|---|
| 时间范围 | API 使用 UTC 时间戳，建议统一为 RFC 3339 字符串。`start` 包含，`end` 不包含。按帧的采集时间统计。 |
| 流列表 | 返回 A/B 端 IP 和端口、协议、首末包时间、双向包数与字节数，以及能判定时的会话发起方向。用 `limit` 和 `offset` 分页并固定排序。同一记录按批次内双向五元组聚合。 |
| 方向 | `inbound`、`outbound`、`unknown`。流列表筛会话发起方向，曲线筛每个包的方向。省略 `direction` 表示查询全部。 |
| 曲线 | 每点至少返回 `bucket_start`、`packet_count`、`byte_count`，时间粒度为一秒。只在已完成且有覆盖的范围内补零，缺测或未到的数据保留为缺口。 |
| 计数口径 | 包总数和纳入统计的包数分别返回。流与曲线统计范围统一，字节数使用记录的原始帧长度。 |
| ID | `import_id`、`job_id` 对应后台任务。`capture_id` 对应已入库的结果。节点历史由 `node_id` 和 `capture_id` 一起定位。 |
| 错误 | 建议统一为 `{"error":{"code":"CAPTURE_BUSY","message":"该节点已有抓包任务"}}`。区分参数无效、未授权、文件过大、任务冲突、节点不可用和上游超时。 |

P1 的告警提供只读查询：本地结果使用 `GET /captures/{capture_id}/alerts`，节点结果使用 `GET /nodes/{node_id}/captures/{capture_id}/alerts`。至少返回规则、触发时间窗、阈值、观测值和批次 ID。中心跨节点告警汇总后续再定。

## P2.1 已实现的补充契约（0.5.0 / schema v5）

以下路径均以 `/api/v1` 开头；Agent 的监控、存储和结果资源仍由 Panel 在前面添加 `/nodes/{node_id}` 进行固定路径代理。限时任务保留原契约，与持续任务互斥。

| 方法 | 路径 | 语义 |
|---|---|---|
| POST / GET | `/monitor/jobs` | Agent：创建 / 分页列出持续任务；创建仅接受 request_id、interface、profile、local_ips、source_label |
| GET | `/monitor/jobs/{job_id}` | 状态、完整任务累计计数、已闭合/已解析时间、待处理数、延迟、缺口、工具实测质量 |
| POST | `/monitor/jobs/{job_id}/pause`、`resume`、`stop` | 用户暂停、条件恢复后手动恢复、停止并处理尾段；不自动恢复采集 |
| GET | `/monitor/jobs/{job_id}/segments` | 分页分段记录；稳定 sequence、capture_id、状态、包/字节计数；结果删除后 capture_id 为 null |
| GET | `/monitor/jobs/{job_id}/traffic` | interval_seconds=1/60/3600，direction 可选，limit 默认 300、最大 3600；按时间升序返回最新观测桶 |
| GET / PUT | `/storage` | 查看最新容量快照及当前原包账本、磁盘和策略，或保存策略并调度后台维护 |
| POST | `/storage/maintenance` | 返回 202 和清理任务状态，可提供 UUID `request_id` 用于安全重试 |
| GET | `/storage/maintenance/{task_id}` | 查询清理任务、当前阶段和终态 |
| POST | `/enrollments` | Panel：生成 600 秒、一次性凭据，body 为 name；只返回这次短期凭据 |
| POST | `/enrollments/exchange` | 安装器：提交 enrollment_token 和 base_url，单次兑换独立 Agent 凭据并登记节点 |
| POST | `/nodes/{node_id}/credentials/rotate` | Panel：后台轮换并核实，浏览器响应不含永久凭据 |
| POST | `/credentials/rotate` | Agent：已认证 Panel 提交 rotation_id/token，持久化替换；重启沿用有效凭据 |

监控状态为 `queued / running / paused / stopping / completed / interrupted`。`paused` 仍占用节点采集名额；服务重启只重放已落盘分段。正常运行仅启动一个 dumpcap；恢复使用新进程及独立文件名前缀，避免同秒重启时分段路径碰撞。

实时响应声明 `semantics: closed_and_analyzed_segments_only`。任务累计值跨刷新与结果删除保持稳定；曲线只包含已发布、尚在所选层保留范围的观测桶，不把未观察到的时间补零。默认每 2 秒刷新、正常延迟目标 30 秒；`lag_seconds` 是距最近完成解析的等待时间。分段时间字段为 UTC Unix 秒，任务/批次摘要为 UTC RFC 3339。

历史 `/captures/{capture_id}/traffic` 增加 interval_seconds=1/60/3600。该粒度已过保留目标时返回 `410 / TRAFFIC_RESOLUTION_EXPIRED`，不以空秒冒充有效零值。批次摘要提供 traffic_resolutions、metadata_available、raw_layer、raw_snaplen、protected_until、monitor_id、segment_index、tool_statistics、flow_identity。

常驻索引的 L1 包响应中，captured_length 为当前保留长度，original_captured_length 为入库时捕获长度，frame_length 始终为原始帧长；bytes 长度与当前 captured_length 一致。元数据过期返回 `410 / PACKET_METADATA_EXPIRED` 或 `FLOW_METADATA_EXPIRED`；没有原包时字段/bytes 为 410，未过期元数据列表可继续访问。手动原包清理继续清除包索引并保留流和聚合。

0.7.10 新增的查询和留存字段如下。

- 存储策略 `metadata_days` 为逐包目标，`flow_days` 可空，空值跟随逐包，填写时不得短于逐包，最长 365 天。共享 `metadata_quota_bytes`。快照增加 `usage.packet_bytes`、`usage.flow_bytes` 与 `usage.retained_spans`。前两项含所属索引，未知为 null。跨度按 packets、flows 分别给出最早时间、最晚时间和批次数，中间可能有缺口。逐包回收后仍可有 `metadata_available=true` 和 `packet_index_status=unavailable`，此时仅会话仍保留。持续任务历史增加 `retained.flow_only_segments`。
- 持续任务 `/analysis/monitors/{job_id}` 下的 traffic、flows、ips/query、packets、insights、alerts 返回 `participation`。请求边界 `requested` 是原始时间对，确认区间 `ranges` 为 Unix 秒半开区间并集，最多 512 项，超限 `truncated=true`。另给来源 `source`、粒度秒数 `grain`（无固定粒度为空）、`status`（complete、partial、unavailable、unknown）、`known_count`、`missing_count`、`unknown_count`。计数按分段，曲线按当页有效桶，告警按全量相交事件。无匹配不表示数据不可用。无告警记录不代表完整执行检测。
- 曲线 `retention` 分列 packets、flows、L0、L1、aggregate、raw_missing 及已出现的桶状态区间，`retention_truncated` 标记数量上限。`coverage.retention_version` 按所选范围的分段留存计算，可用于更新展开的缺口明细。只有具备逐包索引的区间才支持任意精确包筛选。
- 持续任务包列表及其物理分段的 `/captures/{capture_id}/packets/{packet_id}`、`/bytes` 可显式指定 `?replay=true`。列表最多 4 文件、16 MiB、25,000 帧，临时索引 60 秒过期。列表来源 replay 或 replay_l1，重解析的帧标记 `replay=true`，L1 的 `original_captured_length` 未知时为 null。字节响应头 `X-Packet-Source` 区分 index-L0、index-L1、replay-L0、replay-L1。超限 413，缺少原包 410，繁忙 503，超时 504。缩小选区或导出原包，不将结果写回常驻层。

`usage.metadata_accounting` 为 `table_pages`（L2 表与索引页）、`l2_allocation_upper_bound`（缺少 dbstat 时从整库活跃页起算的 L2 增量上界）或旧节点的 `database_active_page_upper_bound`。缺少 dbstat 时 L3 显示整库活跃页，两层数值不可相加。原包容量为实际文件加采集和转换预留，最高 5 GiB，包含异常保护。配额降到当前用量以下返回 409。

`GET /storage` 中的 `disk.min_free_bytes` 为清理线，取 256 MiB 与卷容量 15% 中的较大值。`disk.resume_free_bytes` 为自动恢复所需的空闲字节数，取卷容量 18% 与清理线加采集余量中的较大值。采集余量取 64 MiB 与 `(MONITOR_QUEUE_SIZE + 4) × MONITOR_SEGMENT_BYTES` 中的较大值。`disk.safe` 和 `disk.resume_safe` 分别表示是否达到这两条线。位于两线之间时，正在运行的任务可继续采集，已暂停且允许自动恢复的任务会按恢复线分批回收。旧节点可能仅返回 `disk.safe`。

当 `usage.metadata_accounting=table_pages` 且当前账本的 `capacity.metadata_exact=false` 时，节点会在后台重新校准 L2。恢复检查不等待扫描，校准期间不根据保守上界执行提前回收或自动恢复回收。校准完成后可通过 `capacity.metadata_exact` 和 `usage.metadata_bytes` 核对账本，分项仍以各自的采样时刻为准。

从 0.7.8 起，`usage.metadata_bytes` 和 `usage.aggregate_bytes` 读取最近一次成功采样。首次采样前两者为 `null`。响应的 `capacity` 提供 `state`（`fresh`、`stale`、`refreshing` 或 `failed`）、`stale`、`measured_at`、`attempted_at`、`error` 及采样耗时 `l2_scan_ms` 和 `l3_scan_ms`。刷新失败时继续提供最近成功值及错误原因。P2.2.8 增加 `metadata_at`、`metadata_exact`、`version`、`current_version`，标识 L2 核算时刻、精确性和快照/当前版本（schema、L2、L3）。未变化时复用原测量时刻。L2 取数耗时包含等待共享校准或直接读账本，不能据此推断发生了一次全表遍历。GET 的 `Server-Timing` 单列 `policy`、`ledger`、`disk`、`l2`、`l3`、`metadata_lock`、`assets` 和 `serialize`。其中 `l2` 和 `l3` 是读取快照的耗时，代理另记 `agent_rpc`。

清理状态包含 `task_id`、`state`、`phase`、开始和结束时间、`capacity_safe`（原包及磁盘水位）和 `error`。重复提交同一 `request_id` 返回已登记任务。当前有任务执行时，新 ID 返回 `409 / MAINTENANCE_IN_PROGRESS`，空请求体返回当前任务。服务重启将未结束的任务标为 `interrupted`，已登记的文件操作由恢复流程继续处理。GET 存储状态附带最近一次清理任务。

`GET /nodes?refresh=false` 读取后台检查缓存；默认刷新行为兼容 P1。Panel 后台默认每 15 秒检查，节点页定时展示 checked_at。工具 dropped/received/ISB 计数的 null 表示不可用，0 为实测零；不将 skipped_packet_count 当作采集丢包，也不累加可能累计的分段 ISB。

## P2.1.1：统一分析、管理员会话与主动通道（0.6.0 / schema v6）

以下为新增或变化的接口；原 HTTP Agent 接口继续兼容。Panel 的管理 API 使用管理员 Cookie 会话，Agent HTTP 使用独立 Bearer。未配置管理员时，只允许回环客户端开发访问；非回环管理 API 返回 `503 / PANEL_AUTH_NOT_CONFIGURED`。配置后未登录返回 `401 / LOGIN_REQUIRED`。

| 方法 | 路径（前缀 `/api/v1`） | 行为 |
|---|---|---|
| GET | `/auth/status` | 公开返回 required、configured |
| POST | `/auth/login` | password；设置 8 小时 HttpOnly、SameSite=Strict 会话，HTTPS 下 Secure；来源每分钟 5 次尝试 |
| POST | `/auth/logout` | 撤销当前会话并清除 Cookie |
| GET | `/captures?include_monitors=true` 或 `/history` | 离线/限时批次与逻辑监控任务的统一历史；物理分段默认隐藏；include_segments=true 可显式读取旧分段批次 |
| GET | `/analysis/monitors/{job_id}` | 跨已完成分段的统一摘要；start/end 为半开区间、RFC3339，最多 9 位小数 |
| GET | `/analysis/monitors/{job_id}/packets` | 按时间、capture_id、packet_id 稳定排序；limit 1–200；过滤 IP、端口、协议、包方向、flow_id |
| GET | `/analysis/monitors/{job_id}/flows` | 在窗口内按双向五元组跨段合计；方向为已知分段发起方向的一致结果，冲突为 unknown |
| GET | `/analysis/monitors/{job_id}/traffic` | interval_seconds=1/60/3600，direction 可选；只返回保留的观测桶，不生成缺口零值；分页 limit 最大 10000 |
| GET | `/analysis/monitors/{job_id}/insights` | 复用互斥协议分布、协议层级与远端 Top N；metric=packets/bytes，top_n=1–50；逐包元数据全不可用时 410 |
| GET | `/analysis/monitors/{job_id}/alerts` | 查询原分段已有告警，保留物理 capture_id，不重新合并或发明检测事件 |
| GET | `/analysis/monitors/{job_id}/coverage` | 保留层级、元数据部分缺失、可用聚合粒度、原包/元数据/聚合不可用范围及采集缺口 |
| PUT | `/monitor/jobs/{job_id}/recovery` | on_restart、on_pressure，默认 false，持久化；创建任务也可传 recover_on_restart / recover_on_pressure |
| POST | `/enrollments` | 新增 transport=http/wss；默认 http 兼容旧客户端；wss 返回可复制 install_command、version 与一次性凭据 |
| POST | `/enrollments/exchange` | WSS 无需 base_url；仅安装器收到 node_id、agent_token；同一凭据再次兑换为 401 |
| GET | `/agent-release` | 登录后获取版本、摘要、更新和卸载命令；未配置 PANEL_PUBLIC_URL 或未构建发行文件时明确报错 |
| GET | `/releases/0.6.0/{filename}` | 公开下载严格白名单：bootstrap-agent.sh、版本 tar.gz、sha256、已配置的公开 panel-ca.pem；不允许任意文件路径 |
| WS | `/link/agents/{node_id}` | Agent 主动连接，Authorization Bearer；拒绝浏览器 Origin；机器调用 Panel 只允许 GET /link/status |

远程统一查询对应 `/nodes/{node_id}/analysis/monitors/{job_id}[/resource]`，恢复策略对应 `/nodes/{node_id}/monitor/jobs/{job_id}/recovery`。逐包详情、协议树和二进制字节继续使用 `/nodes/{node_id}/captures/{capture_id}/packets/{packet_id}[/bytes]`，禁止将逻辑 job_id 当作物理 capture_id。

统一摘要的 analysis_kind=monitor、monitor_status、coverage 与 analysis_statistics_available 明确区分任务状态和可查询层级。元数据部分过期时，列表/会话仅统计仍可查询记录；总包/字节数可回退到各段仍保留的最细聚合。若聚合也缺失或边界无法由粗粒度精确表达，coverage.totals_available=false，界面显示不可用；不把保留期外的未知值称为零。聚合口径由 totals_from_aggregates 与 aggregate_boundary_uncertain 声明。历史摘要是全任务范围，分析页最近窗口是当前范围，两者可以不同。

从 0.7.7 起，分析摘要支持 `light=true`。该模式返回选区的帧总量与覆盖摘要，`flow_count` 在当前选区已有精确缓存时返回，其他情况返回 `null`。默认摘要继续返回精确去重会话数。列表的 `coverage` 含 `gap_count`、`unavailable_count` 和 `detail_included=false`。使用同一 `start` 和 `end` 请求 `/analysis/monitors/{job_id}/coverage` 获取缺口和不可用区间明细。默认完整摘要仍内联这些明细。

选区帧总量优先使用完整分段保存的原始帧计数，边界逐包得到精确计数。过期的边界只有在保留桶能精确表达完整帧口径时才计入。若选区总量无法完整计算，响应中的数值是已知部分，`totals_count_basis=known_captured_frames` 与 `coverage.totals_available=false` 明示该状态。`traffic` 保持曲线的桶粒度与已分析报文口径。

六条分析接口通过 `Server-Timing` 报告本次实际执行的 `segments`、`coverage`、`scan`、`aggregate`、`count`、`sort` 和 `serialize`。节点代理追加 `agent_rpc`，涉及地址簿时另记 Panel 的注释和序列化耗时。查询缓存命中时标记 `cache`。阶段定义见 [P2.2.6 交付](../delivery/p226-delivery.md)。

WSS RPC 使用 UUID 请求 ID 关联双向并发请求。JSON 请求字段为 type=request、id、method、path、params（键值对数组）、body。响应为二进制帧：4 字节大端 JSON 头长度、JSON 头（id/status/白名单 headers）、原始响应 body。最大 body 32 MiB，每端最多 16 个待响应请求、8 个正在执行请求；心跳 10 秒、WebSocket ping 15 秒，读取超时 45 秒，重连按 1–30 秒退避并加抖动。命令默认 3 秒、查询默认 45 秒，可按现有节点超时设置调整。断线会结束待响应请求，后台任务仍由 Agent 本地管理；创建请求超时后沿用业务 request_id 重试。

接口白名单在 backend/nodes/link.py 双端检查；不转发登录、节点登记或任意路径。令牌轮换使用既有持久化日志，WSS 在新凭据提交后重连；响应丢失时可凭待完成凭据核实并恢复。删除节点会关闭通道。Panel 必须单进程运行；持久连接与 Hub 不跨进程共享。

## 持续流量覆盖修复（0.6.1 / schema v7）

本节替代上述持续流量接口的稀疏桶契约。`/monitor/jobs/{job_id}/traffic` 与 `/analysis/monitors/{job_id}/traffic` 共用覆盖查询，返回 `semantics: confirmed_capture_coverage`；节点代理路径保持一致。秒、分钟、小时和每种方向使用相同语义，分页按时间桶计算。

每点新增 `state`、`reason`、`connect_prev`。`state=observed / zero` 时计数为数字；`pending / gap / expired / unavailable` 时 `packet_count / byte_count` 为 null，已有部分统计可放在 `partial_packet_count / partial_byte_count` 中。客户端必须保留 null 缺口，并遵守 `connect_prev=false`。旧数据没有采集覆盖证据时返回 `observed_partial`，仅展示实测值，不连接、不反推空闲零值。

分段响应新增 `capture_run_id / coverage_start / coverage_end / coverage_source`。覆盖时间与首末报文时间独立，完全没有报文的分段也保留记录；正常闭合、解析完成且相应粒度统计未过期的区间在查询阶段补零，不为每个空闲秒写入持久桶。粗粒度桶跨暂停、待解析或过期区间时同样保留缺口。详细状态及迁移说明见 [持续流量曲线修复交付说明](../guides/continuous-traffic-coverage-fix.md)。

发行下载路径更新为 `/releases/0.6.1/{filename}`，Agent 安装与更新命令随版本及校验摘要生成。

## P2.1.2 长期运行与实时刷新（0.6.2 / schema v8）

- `GET /monitor/jobs/{job_id}?light=true` 返回 `data_version` 和 `status`。原任务详情、分页任务和跨段摘要携带相同的 `data_version`，版本按任务递增，适合检测当前监控数据是否需要重新查询。节点代理路径接受相同参数。
- 任务详情新增 `lost_segments`、`failed_segments` 和 `queue_pauses`，分别统计可确认的轮转文件丢失、解析失败和队列压力暂停。自 0.7.9 起，`tool_statistics` 绑定单次 dumpcap 的 `run_id`。重新入队立即清空旧值，运行中和无法解析工具报告时 `available=false`，`received` 和 `dropped` 均为 null。旧节点无运行标识时面板标为未绑定。已迁移的旧任务从升级后的新事件开始累加这些计数。
- 工具记录还可返回 `launched_at`、`stop_requested_at`、`process_exited_at`、`coverage_started_at`、`coverage_ended_at`、`drained_at`、`drain_ms`、`ring_files_at_stop`、`unregistered_at_stop`、`pending_at_stop`、`heartbeat_retries` 及 `resume_gap_ms`。时刻均为 UTC。进程退出进入 stopping，最终状态在排空后发布。覆盖以文件证据和最后确认的进程边界为准。恢复前的缺口只有在新文件出现后才闭合。
- `coverage_write_busy` 表示用于记录覆盖的写入持续受阻，`coverage_failed` 表示停止边界无法确认，`finalization_failed` 表示清算未能写入。守护流程在写库恢复后重放文件。自动恢复需现有策略明确允许、两次连续健康、环形文件和待解析段排空、原包预留与元数据水位满足条件、SQLite 可写。手动暂停和普通 `process_failed` 不触发自动重启。
- 触顶后的有界提前回收在 `storage_events` 中单列 `metadata_watermark`，与 `metadata_quota`、`metadata_retention` 分开记录。事件的 `capture_id` 标明对应段，`byte_count` 表示释放的 L2 活跃页字节，主文件大小可能保持不变。阈值计算和边界见 [P2.2.8 交付记录](../delivery/p228-delivery.md)。
- `performance` 返回本进程最近 128 个分段中属于当前任务的样本，以及节点后台压缩、截断和维护耗时。阶段字段包含 `samples`、`latest_ms`、`average_ms`、`p50_ms`、`p95_ms`、`p99_ms`、`max_ms` 和 `over_period`。最后一项为超过本机 `segment_seconds` 的次数。吞吐量使用解析开始至提交的阶段总耗时，队列深度见 `pending_segments`。
- `stages.capacity` 包含 `capacity_precheck`、`capacity_page_count`、`capacity_transaction_check`、`capacity_reclaim_wait` 和 `capacity_dbstat`。常态发布不扫描 dbstat。写权等待 `lock_wait`、持有区间 `lock_hold` 在重试时各自累计。计算 `processing` 时排除接收、排队、容量子项及与写入阶段重叠的持锁区间。
- `background` 按阶段各保留 128 次，包含共享核算 `l2_calibration`、实际扫描 `capacity_dbstat`、回收互斥等待 `retirement_lock_wait`、删除 `capacity_reclaim_delete`、复核 `capacity_recheck`。后台耗时可与分段等待重叠。`capacity_counters` 是节点进程级累计值，按来源区分扫描、复用、加入等待、版本过期及回收。节点有界记录最近 64 个超周期事件，`slow_operations` 最多返回当前任务和后台最近 20 个。重启后重置。
- 开始或恢复时若整库上界不能证明安全，L2 正在校准则返回 `409 / METADATA_CALIBRATING`。无法可靠核算或已超限时返回 507。发布中失去核算依据会回滚并记录 `METADATA_CALIBRATION_REQUIRED`。
- `GET /capture/interfaces` 保持响应结构。Linux 返回 dumpcap 来源和 `ip -j link show up` 的交集，再应用 `CAPTURE_INTERFACES`。查询失败返回 `503 / INTERFACE_QUERY_FAILED`。
- 监控兼容既有 HTTP 与 WSS Agent。版本化安装文件位于 `/releases/0.6.2/{filename}`。

## P2.2.1 选区与分页（0.7.1）

- `/captures`、`/history`、物理与监控 `/flows`、`/packets` 支持 `sort` 和 `order=asc|desc`。指定排序时响应回显两个字段。
- 报文排序列为 `packet_id,timestamp,frame_length,source_ip,destination_ip,source_port,destination_port,protocol`。会话为 `start_time,end_time,duration,packet_count,byte_count,a_ip,b_ip,a_port,b_port,protocol`。历史为 `created_at,packet_count,file_size`。
- 物理 `/flows?windowed=true&start=…&end=…` 与监控 `/flows` 返回窗口内计数及 `count_scope=window`。查询支持纳秒时间，过滤为 `[start,end)`。保留完整批次流记录的旧调用继续按流相交过滤。
- 物理 `/alerts` 接受相同时间边界，返回与选区相交的告警和 `window_applied=true`。分析分页查询的 SQLite 计算时限为 30 秒。

## P2.2.2 IP 统计与地址簿（0.7.2 / v9）

- `POST /captures/{id}/ips/query` 与 `POST /analysis/monitors/{id}/ips/query` 接受 JSON 的 `start,end,view,ip,trust,min_flows,min_packets,min_bytes,sort,order,limit,offset`。视角为 `remote/source/destination/endpoints`，排序支持 `ip,flow_count,packet_count,byte_count,first_seen,last_seen`。返回选区可查询报文数、未归属数、分页记录，监控另附覆盖。
- `/packets` 和 `/flows` 接受 `ip_side=any|source|destination|remote`，用于保持下钻口径。非 `any` 的会话查询从对应报文重新聚合。
- Panel 的 `GET/PUT/DELETE /address-book` 按精确地址及可选 `node_id` 读取、更新与移除。列表的 `address_notes` 由 Panel 按页补充。节点级条目优先，信任标记的筛选解析发生在 Panel。

## P2.2.3 跨分段检测（0.7.3 / v10）

- `GET/POST /detection/rules` 和 `PUT/DELETE /detection/rules/{id}` 管理规则。新增类型为 `port_scan,host_scan,syn_burst,tcp_failures`，支持 `window_seconds,threshold,severity,enabled`，修改后更新版本。
- 物理批次和统一监控的 `GET /events` 接受选区及分页，返回相交事件、规则快照、峰值、合并窗口、证据区间、完整/截断/受保护分段及检测队列状态。
- `POST /events/evaluate` 接受 JSON 的 `start,end`，用已发布报文评估相交固定窗口，并返回变更窗数和是否达到预算。重复评估以相同事件 ID 和命中窗口幂等更新。

## P2.2.4 批量管理与导出（0.7.4 / v11）

- `POST /imports` 每个 multipart 请求含一个文件。可选 `request_id` 为 UUID，与文件内容、文件名、来源标签、规范化本机地址绑定。相同请求返回原任务，内容冲突返回 `409 / IMPORT_REQUEST_CONFLICT`，原任务结果已删除返回 `410 / IMPORT_RESULT_REMOVED`。达到 20 个未完成离线导入时返回 `503 / IMPORT_QUEUE_FULL`。
- `POST /captures/batch` 接受 `capture_ids`（1–50 个 UUID）及 `mode`（`raw` 或 `batch`）。每项返回 `capture_id,status,message`，失败或跳过项另附 `code`。状态为 `completed,failed,skipped`。同一 ID 去重，作用域限于所请求实例。
- `POST /captures/export` 接受同样的 `capture_ids`。`POST /captures/{id}/packets/export` 和 `POST /analysis/monitors/{id}/packets/export` 接受 `packets`（1–200 个 `{capture_id,packet_id}`）。成功返回 `application/zip`，带附件名和 `Cache-Control: no-store`。`manifest.json` 的 `items` 显示逐项结果。选包归档在存在可提取帧时附 `packets.pcapng`，记录真实帧长、捕获长度、时间精度与截断标记。
- 各导出接口使用同一个并发槽。归档上限 16 MiB，选包扫描最多 64 MiB、12 秒。节点代理允许同样的固定 POST 路径，将 ZIP 和附件响应头经 HTTP 或 WSS 返回。

## P2.2.5 自定义着色与本地 GeoIP（0.7.5 / v12）

- Panel `GET /packet-coloring` 返回 `enabled,rules,revision`。`PUT /packet-coloring` 提交完整有序规则及原版本，版本冲突返回 `409 / COLORING_REVISION_CONFLICT`。最多 24 条规则。每条规则含 `name,enabled,color,conditions`，颜色是 6 位十六进制。条件支持 `protocol,source_ip,destination_ip,source_port,destination_port,direction,min_length,max_length,tcp_flags`。字段间逻辑为 AND，TCP Flags 要求选中的标志全部出现。
- Panel `GET /geoip/status` 返回 `country` 和 `asn` 的 `state,version,updated_at`。状态为 `disabled,unavailable,ready,stale`。一次成功更新后，后续查询使用新版本。加载失败时可沿用上一有效版本并报告 `stale`。
- 配置任一数据库后，Panel 在本地与代理的会话、IP 聚合、逐包列表响应增加 `geoip_status`。记录的 `address_geo` 以该行规范化 IP 为键，值含 `kind` 和可用的 `country_code,country_name,asn,organization`。地址簿、查询排序及统计口径沿用原接口。两项配置接口都属于 Panel，无 Agent RPC 路径。

## 持续监控历史轻量摘要

- `/history`、`/captures?include_monitors=true` 及节点代理返回 `count_basis=cumulative_published_segments` 的监控行。`total_packet_count,total_byte_count,processed_segments` 读取已持久化的累计发布计数。`retained` 提供当前索引、原包文件和聚合层的可用性及数据量。`flow_count` 与逐包分析分类计数为 `null`，完整统计及覆盖通过 `/analysis/monitors/{id}` 查询。
- `Server-Timing` 提供 `history_sql,task_summary,serialize`。节点响应附加 `agent_rpc`，有健康探测时附加 `agent_probe`。`/monitor/jobs` 列表提供累计量、状态、时间与待解析数，事件和性能记录由 `/monitor/jobs/{id}` 提供。
- 计数语义、复测方式和同库实测见 [持续监控历史查询性能](../performance/monitor-history-query-performance.md)。


