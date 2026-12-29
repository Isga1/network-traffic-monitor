# 持续监控历史查询性能修复

`GET /api/v1/captures?include_monitors=true`、`GET /api/v1/history` 和对应节点代理使用同一个历史查询。查询在一个 SQLite 读快照内确定总数及页内 ID，再按页批量读任务、批次与留存。任务摘要跟随持久化的运行状态、`data_version`、启动／停机时间及最后闭合／解析时间。采集、发布和留存的写入流程沿用原有事务。

## 历史列表口径

- 监控行的 `count_basis` 为 `cumulative_published_segments`。`total_packet_count` 和 `total_byte_count` 来自 `monitor_jobs.processed_packets` 和 `processed_bytes`，表示任务中成功解析并发布的关闭分段的累计包数与原始帧字节。已发布分段在留存回收后继续计入累计量。
- `retained` 单独报告当前仍有逐包索引的分段、包数、帧字节，完整与截断原包的可用段数，以及仍只存聚合或缺少统计的分段。`raw_file_bytes` 是两层原包文件当前登记的大小之和，包含压缩后的实际文件大小。某段同时保留两层原包时，其可用层计入完整段，文件大小包含两个文件。
- 历史监控行的 `flow_count`、`analyzed_packet_count`、`analyzed_byte_count`、`skipped_packet_count` 为 `null`。`analysis_statistics_available` 指示当前能否从所有分段的逐包元数据生成完整分析。精确双向五元组及完整时间覆盖通过 `/analysis/monitors/{id}` 按需查询。历史页显示“打开分析查看”，并分别标明累计量和逐包留存。
- 物理批次维持原有统计。监控包数排序使用与列表显示一致的累计计数，同值按稳定键排序。文件大小列保持物理批次排序，监控行置于缺失值位置。节点分别在本机查询自己的 SQLite。

## 分阶段计时

成功的历史响应使用 `Server-Timing`。时间单位为毫秒。Panel 经 HTTP 或主动 WebSocket 保留 Agent 阶段值，并增加 `agent_rpc`。`agent_rpc` 计量 Panel 发起请求到收完节点响应的耗时，包含 Agent 处理时间。需要补查节点健康状态时，耗时单列为 `agent_probe`。

| 指标 | 含义 |
|---|---|
| `history_sql` | 确定页内 ID、排序及查询总数的 SQL |
| `task_summary` | 批量查询与组装页内批次、任务、留存摘要 |
| `serialize` | API 模型校验与 JSON 编码 |
| `agent_rpc` | Panel 读取完整节点响应的往返耗时 |

## 同库基准

Windows、4 逻辑 CPU、回环 HTTP Agent。用 TShark 解析 `document/testdata/tcp-baseline.pcapng`，将实际字段、帧长、纳秒时间与流映射按时移重放入 12 个任务、1,536 个分段，共 **2,118,144 条监控逐包记录**。SQLite 文件 938,258,432 字节。每个任务仍只有 36 个不同双向五元组。前后使用同一 SQLite 文件，测试 Panel 节点历史 API，每种查询预热一次后测量九次。基线为 `c6e9b89`，基线测试副本只添加了同口径的计时。

| 查询 | 阶段 | 优化前中位 / P95 (ms) | 优化后中位 / P95 (ms) |
|---|---|---:|---:|
| 首页，10 行 | 端到端 | 5,289.58 / 6,042.35 | 49.61 / 55.12 |
| 首页，10 行 | 分页 SQL | 7.00 / 8.19 | 5.58 / 7.46 |
| 首页，10 行 | 任务摘要 | 5,248.95 / 6,000.97 | 8.25 / 12.81 |
| 首页，10 行 | 序列化 | 5.10 / 9.76 | 1.21 / 2.97 |
| 首页，10 行 | Agent RPC | 5,274.32 / 6,025.51 | 32.23 / 38.09 |
| 包数升序，偏移 2，10 行 | 端到端 | 7,072.92 / 16,770.40 | 48.70 / 54.76 |
| 包数升序，偏移 2，10 行 | 分页 SQL | 6.73 / 9.29 | 6.45 / 7.61 |
| 包数升序，偏移 2，10 行 | 任务摘要 | 7,033.52 / 16,707.95 | 7.92 / 10.69 |
| 包数升序，偏移 2，10 行 | 序列化 | 6.82 / 8.31 | 0.71 / 1.35 |
| 包数升序，偏移 2，10 行 | Agent RPC | 7,057.34 / 16,742.16 | 30.20 / 34.02 |

首页响应体从 136,845 字节变为 13,734 字节。默认 `NODE_QUERY_TIMEOUT_SECONDS` 为 45 秒，基准使用原设置。

## 持续采集回归

在同一基准库上，使用 dumpcap 在回环网卡以一秒分段采集指定 UDP 端口。每组产生 12 秒测试流量。加入历史轮询时，共完成 107 次查询，历史页在采集进行中观测到累计包数增长 2,063。

| 查询负载 | 发包 / 发布包 | 发布分段 | 停止后待处理 / 丢失 / 失败 / 队列暂停 |
|---|---:|---:|---:|
| 无历史轮询 | 2,307 / 2,307 | 13 | 0 / 0 / 0 / 0 |
| 并发历史轮询 | 2,340 / 2,340 | 13 | 0 / 0 / 0 / 0 |

受载时历史延迟中位数 46.11 毫秒，P95 为 92.59 毫秒。

## 复测与列表排查

- `python scripts/benchmarks/benchmark-monitor-history.py seed <空数据目录>` 使用真实样本准备逐包数据库。在这个目录依次启动待比较的 Agent，单进程使用同一个 SQLite 文件。将 `BENCHMARK_AGENT_TOKEN` 设为隔离实例的测试令牌，运行 `python scripts/benchmarks/benchmark-monitor-history.py measure http://127.0.0.1:<端口> --repeats 9 --output <结果.json>`。旧版本在没有阶段计时的情况下仍可测端到端与 RPC。
- 实采复测将 Agent 限制在回环网卡，`MONITOR_SEGMENT_SECONDS=1`，采集预设 `history-benchmark` 使用 `udp dst port 18983`。运行 `python scripts/benchmarks/benchmark-monitor-history.py live http://127.0.0.1:<端口> --seconds 12 --output <结果.json>`。
- `/monitor/jobs` 原来按行查询最近 50 条事件、待解析数并计算性能分位。现在一次分页和一次按页汇总待解析数，`events` 与 `performance` 由 `/monitor/jobs/{id}` 读取。`/captures` 的物理批次清理状态也改为仅查询本页所需记录。
- `/imports`、`/capture/jobs`、`/monitor/jobs/{id}/segments` 已分页读取记录。节点列表的实时健康探测有并发限制，可用 `refresh=false` 读取登记状态。会话、报文及 IP 分析接口按各自查询范围计算结果与覆盖，它们只服务于分析工作区。
