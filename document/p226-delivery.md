# P2.2.6 大时间窗口查询性能

## 查询路径

| 接口 | 完整分段 | 边界与特殊条件 |
| --- | --- | --- |
| 摘要 | `captures` 中的原始帧和已分析计数 | 纳秒边界按 `packets_capture_time` 读取。逐包层过期时使用可证明完整的留存计数 |
| 会话 | `flows` 的双向包数、字节数、首末时间。跨分段按协议和标准化双向端点再次分组 | 边界逐包计算。应用协议栈、按包的源或目的地址等筛选使用精确回退 |
| 报文 | 分页总数读取分段计数。时间序互不重叠的分段按各段计数跨过偏移量。按长度深分页分段统计长度与名次 | 有关分段的时间索引读取边界和当前页。重叠时间、自定义排序和包级筛选保留精确 SQL |
| 分布 | 合并 `capture_insights` 保存的完整分布，再计算全窗 Top N | 边界、旧数据缺少分布和特殊筛选逐包计算 |
| IP | 四种视角复用会话的方向计数。无五元组报文通过 `packets_capture_flow` 的空值区间补齐 | 源和目的视角按计数或地址排序时，仅精确核对当前页的首末时间。按首末时间排序时保留逐包回退。每个 IP 的会话数按双向五元组去重 |
| 曲线 | `monitor_buckets` 提供流量，采集文件覆盖与保留证据判断零流量、缺口和待发布 | 延用曲线时间桶口径，查询仅生成当前页的采样点 |

显式时间选区采用左闭右开。逐包时间使用秒和纳秒比较。完整分段判断在浮点首末时间可能跨界时使用时间索引确认首末报文。原始帧总量和曲线的已分析报文是两个既有口径。对于仅剩汇总的选区，响应另外标明已知部分和总量是否完整。

每个节点进程有独立的 LRU。上限为 128 项和 24 MiB 的对象大小估算，单项上限为 3 MiB。请求结果按任务、纳秒选区、筛选与排序条件、相交分段的数据版本和留存状态复用。重算覆盖摘要和对外任务版本，固定窗口之外的发布不会清掉窗口结果。小型会话聚合可供摘要和不同分页复用，高基数结果仅缓存有限的页。协议分布按固定的六小时块复用完整分段，滚动时重算变化的块与边界。

Panel 独立加载轻量摘要、曲线和当前分析标签。自动刷新期间保留已有数据、筛选和页码。过期请求可传递取消信号到 HTTP Agent 或已协商取消能力的 WSS Agent，SQLite 查询在进度回调退出。曲线依据当前窗口或缩放视口选择秒、分、小时粒度，手动粒度仍可用。缺口明细仅在展开后请求。

新分段在暂存逐包索引时同时计算有界的帧长度直方图，每段最多 4,096 个长度值。直方图与 `capture_insights` 一起原子提交，按已有聚合保留策略淘汰。长度深分页用完整分段的直方图定位名次，用物理批次 ID 和包 ID 保证并列顺序。边界和缺少直方图的历史段走精确读取路径。

## 分钟索引取舍

在 500 万报文库上把三个候选分钟表写入独立 SQLite，用实际页数记录空间。五元组候选保留每分钟的身份和计数。对整段或多分钟去重仍需按身份分组。

| 候选 | 索引行 | 实际空间 | 构建 CPU |
| --- | ---: | ---: | ---: |
| 分钟 × 五元组 | 79,810 | 4,612,096 B | 24.00 s |
| 分钟 × 远端 IP × 方向 | 71,118 | 2,961,408 B | 23.34 s |
| 分钟 × 协议栈 | 8,080 | 421,888 B | 14.59 s |

三条构建计划均出现 `USE TEMP B-TREE FOR GROUP BY`。交付采用已有分段统计、查询缓存和薄边界扫描。这样能使大窗核心查询加速，同时免去持续维护分钟键和留存过期时的逐分钟回收。帧长度直方图随现有记录保存，SQLite 仍为 v12。

## 计时与运行命令

`segments` 是任务和分段选择及必要的首末索引探测。`coverage` 是覆盖摘要、缺口或曲线状态的计算。`scan` 是报文读取及与读取融合的边界分组。`aggregate` 是复用分段统计和跨段去重。`count` 是总量或分页计数。`sort` 是排序和取页，`serialize` 是 Agent 或本地实例生成 JSON。`agent_rpc` 覆盖远程调用往返，包含 Agent 内部计时。`panel_annotate`、`panel_serialize` 单独记录地址簿注释与 Panel 响应编码。

在独立目录用 TShark 解析仓库中的真实 PCAP，再重放报文字段。时间按窗口重排，部分分段的地址做一致映射以增加基数。采样文件、分段、帧字段和持久化统计一致。测试库保留跨多个日期的覆盖与缺口。原生并发试验另用 loopback UDP 采集，使用正常的留存配置和真实发布流程。

```powershell
python scripts/benchmark-monitor-windows.py <fixture> --seed 100000 1000000 5000000 6000000
git worktree add --detach <baseline> 8213967
python scripts/benchmark-monitor-windows.py <fixture> --repo <baseline> --extras --explain --repeats 3 --output before.json
python scripts/benchmark-monitor-windows.py <fixture> --extras --explain --repeats 3 --output after.json
python scripts/benchmark-monitor-windows.py <fixture> --index-trial 5000000 --output minute-index.json
python scripts/benchmark-monitor-windows.py <fixture> --verify-counts --output raw-counts.json
python scripts/benchmark-monitor-windows.py <fixture> --native 28 --output capture-concurrency.json
```

每个用例第一轮清空应用缓存，后续轮次复用同一请求。操作系统文件缓存按系统行为保留。端到端请求从 Panel 经 HTTP Agent 执行，记录响应状态、每次耗时、P95、Agent CPU、进程峰值工作集与可观察的 SQLite 临时文件峰值。临时文件以 5 ms 周期采样。高于生产 L2 配额的只读基准使用独立库保留全部记录。生产超时和存储配额继续使用现有配置。

28 秒 loopback 实采期间，在同一节点数据库上滚动查询 100 万报文的历史库。0.7.6 完成 8 次查询，P95 为 8,015 ms。优化版完成 104 次，P95 为 613 ms。两次均发布 3 段，峰值待解析均为 1 段，结束时均为 0，失败段、丢失段和队列暂停均为 0。同期最高发布延迟分别为 10.31 s 和 11.29 s。
