# P2.4.2 安装交互与部署运维

本轮使用应用版本 0.9.2。构建可通过 `monitor-panel --build-info`、`monitor-agent --build-info` 或 Panel 运行环境核对提交、架构与版本。Panel 内嵌 Agent 清单与二进制构建时校验，每个架构独立校验 SHA-256。Github Release 和 GHCR 仍由匹配版本的标签触发。

## 首次安装与注册

- Panel 可留空公网地址。安装器默认监听 `127.0.0.1:8765`，需要远程 Agent 时配置可访问的 HTTPS origin，由反向代理处理 TLS 和 WebSocket。修改配置时回车保留现值，输入 `-` 或传 `--clear-panel` 可以清空。监听地址使用 IP，端口单独指定。
- 在面板节点管理选择 **Panel 同一主机** 或 **远程主机**。OneFile 原生安装只对本机回环可达的监听生成本机命令，本机下载、兑换和主动连接走实际回环端口。命令须在 Panel 主机执行。容器默认没有本机生成功能，使用可达的 HTTPS 地址。公网代理若拦截兑换，终端显示 HTTP 状态及可安全输出的 Cloudflare Ray ID，便于定位对应请求。
- 一次性注册仍为 10 分钟。安装器以无凭据的空请求预检兑换路径，依赖安装后再兑换。新版生成的命令经标准输入传入一次性凭据，程序从权限受限的文件读取。完整命令本身仍含一次性凭据，应避免进入共享记录。面板可核实本次注册是否已兑换、已连接或已过期，也可撤销凭据或删除从未连接的节点。已经过认证连接的节点继续使用普通节点管理。首次安装须完成 Panel 握手才通过就绪检查。

```bash
sudo bash install-panel.sh --configure --panel https://monitor.example.org --yes
sudo bash install-panel.sh --configure --clear-panel --yes
sudo /usr/local/bin/monitor-agent --manage configure --panel https://monitor.example.org
```

Agent 换入口时先更新 Panel 上的目标 origin。可通过 `--ca-file` 提供新地址的私有 CA。Agent 先在目标 origin 上验证由现有节点凭据签出的随机挑战，再切换配置；握手失败会回到原配置。该流程保留节点 ID、长期凭据、账号和历史。若要换到另一个 Panel，应在目标 Panel 创建新注册凭据并按新节点部署。

## GeoIP 与 ASN

原生 Panel 默认从数据目录的 `geoip/country.mmdb` 与 `geoip/asn.mmdb` 读取，可用 `GEOIP_COUNTRY_DB` 和 `GEOIP_ASN_DB` 保留已有位置。交互首次安装询问是否下载，非交互可用 `--geoip`。下载失败可在 **Panel 运行环境** 重试，也可导入文件。更新由 Panel 服务账号完成，校验文件大小、发布方校验值和 MMDB 产品类型，同目录原子替换并热加载。Web 更新只从固定的官方 HTTPS 地址读取，管理员若使用镜像，可在 Linux 主机以 Panel 账号执行 `monitor-panel --geoip country --mirror HTTPS_URL --sha256 UNPACKED_MMDB_SHA256`。镜像校验值从独立可信渠道获取。

DB-IP Lite 每月更新，采用 CC BY 4.0。界面保留数据归属。官方页面使用解包后 MMDB 的 SHA-1，程序另计算 SHA-256 用于核对。 [DB-IP Lite 下载与许可](https://db-ip.com/db/lite.php)

## 数据库与维护

- 新建 OneFile 数据库直接创建 v15 的紧凑表、字典、键映射和索引。已有 v14 的正常升级保持 v14，已有 v15 继续使用 v15。源码部署仍默认 v14，可配置 `MONITOR_NEW_DB_SCHEMA=15` 仅影响新库。
- `sudo /usr/local/bin/monitor-agent --manage migrate --confirm` 在维护窗口停服、备份，复制 SQLite 到隔离候选文件，核对外键、完整性、逐包等价、原包资产和 L2 配额后切换。Panel 同理。预检会报告空间不足；数据库文件可能保留可复用 SQLite 页面，收益按 L2 页计算。执行前会确认已有 v14。失败按恢复日志回退。
- 改密、改端口和改 origin 会重启对应服务，仅备份受影响的配置；改密另备份认证 SQLite 表，失败时恢复旧认证与会话。正常升级和同版修复仍保留程序、配置和一致的数据快照。
- `monitor-agent --manage backups` 列出备份 ID、时间、用量、应用版本、schema 和可用空间。
- `monitor-agent --manage prune --keep 3 --confirm` 按保留数量清理旧备份。也可用 `--backup-id ID` 指定；最新必要回滚点受保护。存在未完成事务时先 `--manage recover`。
- `monitor-agent --manage restore --backup-id ID --confirm` 显式恢复同角色、同主机身份的完整 OneFile 快照。恢复会替换现有历史，并先备份将被替换的状态。Agent 要求匹配原有节点身份。早期没有身份标记的备份继续用原有恢复流程。配置、数据、备份需位于支持原子重命名的同一文件系统。
- 卸载默认保留数据与配置。明示 `--purge-data` 才清除两者；独立备份、专用账户与公共依赖有各自生命周期。

镜像或离线安装均须校验来自可信渠道的哈希。用 `--package FILE --sha256 HASH` 安装本地包，或以 `--download-source HTTPS_RELEASE_BASE --version 0.9.2 --sha256 HASH` 指定受信镜像。Agent 安装会先以服务账号尝试真实抓包探针，兼容现有 wireshark 组和权限，遇到已有非默认能力但探针失败时提示管理员检查配置。


## 构建产物与复测

最终试装构建为 `b890205`。工作区 `artifacts/p24/49529138885/` 保存两个 Panel、两个 Agent、Agent 架构清单、安装脚本与 SHA256SUMS。两种离线包已重新解包核对。任选与 Panel 主机架构匹配的一份即可，Panel 内带双架构 Agent。

| Panel 离线包 | SHA-256 |
| --- | --- |
| panel-offline-0.9.2-amd64.tar | `40ea608833101dd5429e54a78d06293b69318037dba3884207fc35aa88c8233f` |
| panel-offline-0.9.2-arm64.tar | `8b6b52e617fa415f4d28ed4298b0b3d7aafdc9e7d0e13536d51a87d7cd4ecbcc` |

```bash
tar xf panel-offline-0.9.2-amd64.tar
sha256sum -c SHA256SUMS
sudo bash install-panel.sh --package monitor-panel-linux-amd64 \
  --sha256 "$(cut -d' ' -f1 monitor-panel-linux-amd64.sha256)"
```

首次完整构建发现清单字段重名和 GeoIP 状态的兼容问题，增加测试并重跑。最终代码构建通过 215 个后端用例、前端单测和 Web 构建，6 项按环境条件跳过。另在工作区运行 28 个部署、注册与 GeoIP 专项测试。 [常规 CI](https://github.com/Isga1/network-traffic-monitor/actions/runs/49529126837)

2026 年 12 月的官方 Country 和 ASN MMDB 已分别下载、校验和打开。真实 Country 文件经导入 API 更新后，损坏的替代文件被拒绝，旧文件哈希保持一致，状态仍显示可用和上次更新失败。注册用例覆盖无公网 origin、禁止经转发兑换本机凭据、已消费凭据拒绝重复兑换和未连接登记清理。诊断覆盖模拟 403、DNS、TCP、TLS 和超时。Cloudflare 403 由受控响应模拟，实际 WAF 规则仍需从原部署日志确认。


最终构建已在 Ubuntu 22.04 amd64 与 arm64 原生安装。两端先用空公网地址完成安装和回环注册，再保留同一 Agent 身份切换到带受信测试证书的 HTTPS/WSS 入口。验证了新建两端均为 v15、无预装 Python 的 Debian slim 可执行、改密、端口冲突回滚、缺少抓包依赖时拒绝与自动安装路径、保留数据卸载和重装。

跨版本试验从仓库 v0.8.0 源码构建开始，先采集一批 12 个 UDP 报文并登记节点，再升级到本轮单文件，确认 schema 保持 v14。原生持续采集 100 包、轮转 10 个分段。显式迁到 v15 后从匹配快照恢复至 v14，且两次均复核旧报文、WSS、节点 ID 和原始字节。另在服务切换期间终止管理进程，使用事务日志恢复并再次验证。 [跨版本迁移和恢复](https://github.com/Isga1/network-traffic-monitor/actions/runs/49530039788)


Debian 12 和 13 amd64 在 KVM 来宾实际重启，核对 boot ID、两个 systemd 服务的开机启动、WSS 重连、旧报文和重启后的新采集。容器验证通过 amd64 运行与宿主端口探测、两架构 Agent 下载，以及 amd64/arm64 镜像构建。 [原生安装、整机重启与镜像](https://github.com/Isga1/network-traffic-monitor/actions/runs/49529138885)

最终构建覆盖 Ubuntu 22.04 原生 amd64/arm64 和 Debian 12/13 amd64。Debian ARM64 整机重启、RPM 系 OneFile 实机、旧 glibc、容器 ARM64 完整运行和独立文件系统备份仍待回归。Alpine/OpenRC 延用源码渠道。轻量配置入口要求现有服务处于运行状态，故障或停止的服务可使用原安装恢复流程。保留备份的测试覆盖删除旧备份、保护最近备份和拦截未完成事务。HK、JP 未调整，候选包未创建正式标签或推送 GHCR。
