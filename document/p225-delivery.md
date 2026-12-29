# P2.2.5 自定义着色与本地 IP 归属

Panel 与 Agent 0.7.5，SQLite schema v12。启动时迁移并新增 Panel 着色配置表。升级前备份实例数据，先升级 Panel，再按维护窗口升级 Agent。

## 自定义着色

从“数据包浏览”进入“编辑着色规则”。最多 24 条规则，可设颜色、启停与优先顺序，并用当前选中的报文预览。协议、精确 IPv4／IPv6 地址、源和目的端口、方向、原始帧长区间以及 TCP Flags 可组合。每个填写的条件都须满足，标志位要求全部出现。列表用首个命中的自定义规则着色，其他报文采用默认图例。自定义颜色以浅底呈现，选中、悬停与键盘焦点仍可单独识别。

规则由 Panel SQLite 按顺序保存，版本校验防止覆盖其他页面已经保存的编辑。编辑器可恢复默认设置并保存。浏览器中的“报文着色”开关保留个人显示偏好。匹配直接读取当前页的报文元数据。

## 数据来源与安装

数据选择 DB-IP Country Lite 和 ASN Lite 的 MMDB 版本。两者按月发布，采用 CC BY 4.0。可按许可再分发，须保留归属、许可链接和修改说明。页面展示 DB-IP 来源链接，部署者从发布方单独下载数据。 [DB-IP Lite 下载与归属说明](https://db-ip.com/db/lite.php) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)

2026 年 12 月版实测解压后 Country 为 8,412,283 字节、ASN 为 9,732,632 字节，合计约 17.3 MiB。两个 `.gz` 合计约 9.0 MiB，同盘保存下载文件和两套解压库时约需 43.6 MiB。此处校验了发布方列出的解压后文件 SHA-1。 [Country Lite](https://db-ip.com/db/download/ip-to-country-lite) · [ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite)

安装项目依赖后，使用 Panel 服务账号将下载的文件放到临时目录。以下命令把两份数据库安装到 `data/geoip`，版本号与校验值随每月下载文件更新。SHA-1 取自对应发布页的 MMDB 下载栏。

```bash
python scripts/tools/install-geoip-db.py country dbip-country-lite-2026-12.mmdb.gz data/geoip/country.mmdb --sha1 4b021e5c70e810a04ef3eee0eafe85b4b232dd9c
python scripts/tools/install-geoip-db.py asn dbip-asn-lite-2026-12.mmdb.gz data/geoip/asn.mmdb --sha1 3676b2c5b9f79112809a7338ad95c38186782224
```

Panel 的启动环境配置 `GEOIP_COUNTRY_DB`、`GEOIP_ASN_DB` 指向对应文件，建议使用绝对路径。也可以只安装其中一种信息。设定路径后启动 Panel，使用已登录会话检查 `GET /api/v1/geoip/status`。两条路径均为空时，分析页面保持原有响应结构。

更新时对相同的目标路径再次运行安装脚本。脚本在目标目录校验临时文件后原子替换。Panel 在下一次分析查询检测文件版本变化，清除最多 4,096 个规范化地址的缓存。单个库大小上限 64 MiB。安装文件缺失或损坏时，已加载的库继续提供原版本并标为过期，首次启动无法读取时显示未知或不可用。

会话、IP 聚合和包列表使用同一 Panel 本地查询，包括由 HTTP 或 WSS 代理的 Agent 数据。私网、回环、链路本地、组播、共享及保留地址直接显示类别。国别与组织来自离线地址数据，对 VPN、CDN 与 Anycast 仅供地址归属参考。采集地址在 Panel 内查询，地理信息独立于信任标记和异常检测。

## 验收

合成本地 MMDB 覆盖 IPv4、IPv6、映射 IPv4、非公网分类、无结果、成功换库和损坏回退。真实月度数据验证发布类型、解压校验值、占用和三处展示。着色测试覆盖条件组合、首个命中、禁用、非法值、并发版本、重启持久化以及浏览器预览和恢复默认。

本地回归通过 131 项 Python 测试（含真实回环采集）、33 项 Chromium 浏览器测试（含两个独立 Agent）和 8 项前端单元测试。主动回环通道验证了 Panel 地理信息补充、批次文件与选择报文的 ZIP 传输和原包清理。
