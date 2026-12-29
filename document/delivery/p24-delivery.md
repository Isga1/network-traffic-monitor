# P2.4 单文件交付与运维

> 本文保留 0.9.1 的发布记录。当前 OneFile 下载、安装和管理入口见[OneFile 发布与原生安装](../guides/onefile-installation.md)。

本文保留 0.9.0 候选版本的原始验收记录。已发布 [v0.9.1](https://github.com/Isga1/network-traffic-monitor/releases/tag/v0.9.1)，使用新版时请查阅[容量修复和对应构建](../performance/p241-capacity.md)。私有仓库下请使用已授权下载的文件和本地安装参数，公开下载命令需等仓库开放。

## 选择安装方式

| 方式 | 使用场景 | 准备工作 |
| --- | --- | --- |
| Linux 单文件 | Ubuntu、Debian 的 amd64 或 arm64 系统 | systemd、Bash、curl、CA 证书、util-linux、可执行的临时目录 |
| Docker Panel | 已有 Docker 卷或希望容器部署 | 使用 [Compose 说明](../../README.md#docker) 初始化密码并挂载 /app/data |
| 原有源码包 | OpenRC、musl、旧版应用和其他尚未回归的平台 | 沿用 [P2.3](p23-delivery.md) 与[系统兼容记录](../guides/p23-platforms.md) |

OneFile 内含解释器和应用依赖，目标机无需安装 Python、pip、Node.js 或创建 venv。Panel 内嵌 Web 和两种架构的 Agent。单文件不含 Wireshark 系统工具。Panel 可拒绝安装 TShark，节点管理和远程分析仍可用。Agent 必须通过 TShark、dumpcap、ip、setcap 和实际采集权限检查。

### 私有仓库试装

从同一次构建取得对应架构的 Panel 程序、校验文件和相同提交的 `scripts/install-panel.sh`。工作区已汇总的完整目录可直接执行以下命令。独立比对可信来源的 SHA-256 后再以 root 运行脚本。SHA-256 只能发现不一致，不能独立认证发布者。

```bash
set -e
sha256sum -c SHA256SUMS
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) exit 2 ;;
esac
file=monitor-panel-linux-$arch
sudo bash install-panel.sh --package "$file" --sha256 "$(cut -d' ' -f1 "$file.sha256")"
```

若只传一个文件到 Panel 主机，可使用[0.9.1 后续构建的离线包](../performance/p241-capacity.md#试装与局限)。下表仅记录旧版 0.9.0 的两个离线 tar 包。先在空目录解包，再运行上面的校验和安装命令。每个包内包含 Panel、安装脚本与校验文件，Agent 的两种架构已嵌入 Panel。离线仅指应用分发，安装系统依赖仍需可用的软件源。

| 工作区离线文件 | SHA-256 |
| --- | --- |
| panel-offline-0.9.0-linux-amd64.tar | `2ce720eaee4c306002d506b69b15d765cc854470b9e7a5375f9e2485ff97008d` |
| panel-offline-0.9.0-linux-arm64.tar | `f8a9b78657e7aa5e00dd795ceca6160aae1494f2e4c6e073f9abdd1693c81515` |

默认监听 `127.0.0.1:8765`。公网地址填外部可达的 HTTPS 源，例如 `https://monitor.example.org`。由反向代理终止 TLS，放行 WebSocket 升级和大文件下载。安装器不签发证书。仅回环测试可用 HTTP。首次交互会隐藏并确认管理员密码。自动部署时使用 root 所有、权限 0600 的密码文件，长度 12 至 1024 字符。以下示例沿用上面的 file 变量，请使用 0.9.1 对应文件。

```bash
sudo bash install-panel.sh --yes --skip-deps --version 0.9.1 \
  --package "$file" --sha256 "$(cut -d' ' -f1 "$file.sha256")" \
  --host 127.0.0.1 --port 8765 --panel https://monitor.example.org \
  --password-file /root/panel-password
```

### 正式公开发行后

```bash
base=https://github.com/Isga1/network-traffic-monitor/releases
curl -fSL --retry 3 --connect-timeout 12 --max-time 120 "$base/latest/download/install-panel.sh" -o install-panel.sh
curl -fSL --retry 3 --connect-timeout 12 --max-time 120 "$base/latest/download/SHA256SUMS" -o SHA256SUMS
grep '  install-panel.sh$' SHA256SUMS | sha256sum -c - && sudo bash install-panel.sh
```

无参数首次安装选择最新正式版。指定版使用 `--version 0.9.1`。脚本检查架构、下载结果、校验值、程序角色和版本后才进入切换流程。重复执行可选维护菜单。私有期间升级或修复请同时传入已校验的本地包和哈希值。

### Agent 与运行环境

登录 Panel，在节点管理中新建 WSS 注册凭据，复制一次性命令至目标机。升级时使用面板生成的升级命令，保留原节点身份。脚本与匹配架构的程序均从 Panel 下载，按面板提供的哈希校验。一次性命令按敏感信息处理，避免写入共享日志。注册交换后如安装失败且凭据已消费，需要重新签发。Agent 仅需向 Panel 发起连接。

交互默认询问是否安装缺失的系统包。`--yes` 同意自动安装，`--skip-deps` 跳过安装且仍执行 Agent 必需依赖检查。自动化可下载并校验面板返回的脚本，再传入 `--panel`、对应的 `--amd64-sha256` 或 `--arm64-sha256` 和 `--enrollment-file`。私有 CA 可传 `--ca-file`。安装器设置 wireshark 组和 dumpcap 文件能力，限制服务能力集合，以服务账户执行回环采集探针。不要关闭 SELinux 或 AppArmor 来绕过失败。

节点管理中的运行环境卡片展示版本、架构、SQLite、数据目录以及 TShark 和 dumpcap 的检测结果。缺少本地解析工具时可复制对应的系统命令，在主机安装后点击重新检测，按提示重启 Panel。网页不执行 root 包管理命令。

## 维护和恢复

| 操作 | Panel 脚本参数 |
| --- | --- |
| 当前状态和依赖诊断 | `--status` |
| 最新版或指定版 | `--upgrade` 或 `--version 0.9.1` |
| 同版本修复 | `--repair` |
| 修改配置 | `--configure --yes --host 127.0.0.1 --port 8765 --panel https://monitor.example.org` |
| 修改密码 | `--password` 或 `--password --yes --password-file /root/panel-password`，已登录会话将失效 |
| 安装依赖 | `--deps` |
| 中断恢复 | `--recover` |
| 默认保留配置及数据卸载 | `--uninstall` |
| 明确清除配置和数据 | `--uninstall --purge-data`，独立备份、服务账户和系统工具仍保留 |

用 panel 或 agent 替换下列 role。

- 程序安装到 `/usr/local/bin/monitor-<role>`。配置与独立凭据位于 `/etc/monitor-<role>/` 和其中的 `credentials/`。
- 数据库与采集文件使用 `/var/lib/monitor-<role>/`。运行就绪标记在 `/run/monitor-<role>/ready`。服务为 `/etc/systemd/system/monitor-<role>.service`。日志用 `journalctl -u monitor-<role>` 查看。
- `/var/lib/monitor-<role>-backups/` 内按事务 ID 保存旧配置、数据、服务和旧二进制。备份包含凭据及原包，需限制访问并规划清理。每次部署或配置切换会停服和复制数据，耗时随历史库增长。安排维护窗口并留足空间。配置、数据和备份当前须在同一文件系统且目录可重命名。
- 升级前检查可用空间和目录树。停服后复制数据库及 WAL，在副本检查完整性与外键。同文件系统临时文件经 fsync 后原子替换程序。启动后核对 systemd 主进程、就绪版本和 schema。默认保持 v14，已转换的 v15 保持 v15。拒绝直接降级。
- 失败自动恢复。若存在 `binary-pending.json`，先查服务日志，使用对应角色的脚本执行 `--recover`。若已安装程序无法启动，用经校验的同角色候选程序执行 `sudo ./monitor-<role>-linux-<arch> --manage recover`。不要手工删除事务文件。中断回滚后旧数据会移回原目录，失败现场留在备份目录。
- 对原有标准 `/opt/monitor-<role>/current` 部署，沿用同一服务名、配置、凭据和数据目录。先迁移 Panel，再用新面板升级 Agent。原源码树保留用于回退，不要同时使用旧安装器管理同名服务。自定义数据目录须单独规划迁移。旧源码事务先用旧安装器恢复。

## 构建与发布

[最小验证](https://github.com/Isga1/network-traffic-monitor/actions/runs/49310905577) 先确认 PyInstaller OneFile 可行。[首轮原生安装](https://github.com/Isga1/network-traffic-monitor/actions/runs/49312425157) 覆盖 Ubuntu 双架构。单文件在启动时临时解包，需给 /tmp 与 /var/tmp 留出可执行空间。程序恢复宿主动态库搜索路径，持久化目录独立于解包目录。

`onefile.yml` 先在两个原生 CPU 上构建 Agent，再将两个已验哈希的程序、版本绑定安装器和 Vue 静态资源打入两个 Panel。手动运行 `docker.yml` 只验证构建。推送与 VERSION 相符的正式版本标签才触发发布，要求常规 CI、原生安装、重启、旧版迁移和镜像验证通过。镜像发布到 `ghcr.io/isga1/network-traffic-monitor/panel`，Release 保留旧源码包及校验文件，增加四个可执行文件和 Panel 安装脚本。GHCR 与 Release 独立发布，失败重试前检查已有产物。

## 候选版验收记录

本次试装产物来自 [构建 49315029493](https://github.com/Isga1/network-traffic-monitor/actions/runs/49315029493)，对应提交 `dcfb3ee`。工作区位置为 `artifacts/p24/49315029493/`，含四个程序、匹配的安装脚本、单独校验文件和 SHA256SUMS。文件仅保留在工作区及限期 Actions 构建产物内。不要混用此前构建的脚本和程序。

| Ubuntu 22.04 原生环境 | 文件大小（字节） | 服务重启至 ready（ms） | 就绪时 MemoryCurrent（MiB） |
| --- | ---: | ---: | ---: |
| amd64 Panel | 109341504 | 1431 | 204.6 |
| amd64 Agent | 37083624 | 1560 | 130.4 |
| arm64 Panel | 107755840 | 1398 | 199.0 |
| arm64 Agent | 35499136 | 1148 | 124.8 |

每项为一次实测。计时从 systemctl restart 到就绪文件匹配主 PID 与版本，轮询间隔约 100 ms。内存为该时刻的服务 cgroup 记账，包含文件缓存，不能推算峰值或长期负载。两种架构均在没有 Python、pip、Node.js 的 Debian bookworm-slim 容器中执行版本检查。完整 systemd 安装测试在带测试工具的 Ubuntu 主机上进行。

两种架构均完成伪终端交互和非交互安装。最新正式版重定向、指定版本的 GitHub 下载响应由本轮真实文件模拟。首次测试发现 systemctl 分页器阻塞，修复后重跑通过。拒绝安装 TShark 的 Panel 能登录和生成注册凭据。Agent 缺少依赖时拒绝继续，自动安装后经临时 TLS 代理完成 WSS 连接。验证了同版修复、改密、端口切换、绑定冲突失败恢复、默认保留数据重装和显式清理。在切换前后核对了 12 个本机测试 UDP 报文的节点、批次、时间戳和原始字节哈希。

[常规 CI](https://github.com/Isga1/network-traffic-monitor/actions/runs/49315020674) 已通过。另在本地执行了 24 个部署和分发相关测试，覆盖失败回滚、中断后恢复、拒绝降级以及两种架构的版本绑定和校验值。

[跨版本验收](https://github.com/Isga1/network-traffic-monitor/actions/runs/49316427167) 在 Ubuntu 22.04 amd64 从 v0.8.0 原始提交构建并安装两端，完成采集后升级为本次单文件。两端凭据哈希、节点 ID 和 12 个历史报文核对一致。用阻塞的测试服务模拟切换中断，强制终止本次事务管理进程后执行恢复，重新连接并复核相同历史数据成功。该故障注入覆盖进程中断，未模拟主机突然断电。

持续采集一次启动 dumpcap，100 个 UDP 报文入库，轮转 10 个分段，分段丢失与失败均为 0。早期测试在最后一次发送后立即停止，[计数或分段断言失败](https://github.com/Isga1/network-traffic-monitor/actions/runs/49315611769)，当时日志未打印两个实值。随后在测试中增加了最多 10 秒的轮转等待和实际计数记录，保留 100 包精确校验、逐段求和以及至少三个分段的要求。应用的采集和超时逻辑未改动。该结果仅说明已轮转的持续采集通过，立即停止的尾部行为仍待专项复测。

Debian 12 和 13 amd64 使用分别校验过镜像摘要的 KVM 来宾。重启后确认 boot ID 改变、两个服务自启、WSS 恢复，核对两批旧报文，再次采集新批次并清理。Panel 和 Agent 重启至就绪在 Debian 12 分别为 1846、1571 ms，在 Debian 13 分别为 1839、1436 ms。Debian 13 此次就绪时查询到的服务 MemoryPeak 分别为 200.5、186.9 MiB。Debian ARM64 仅完成容器内单文件验证，未覆盖该架构的整机重启。RPM 系仅提供 DNF 依赖分支，未通过本轮单文件实机验收，旧 glibc 发行版请继续使用原有渠道。

[Docker 复测](https://github.com/Isga1/network-traffic-monitor/actions/runs/49317468480) 通过。原构建 49315029493 的六个原生和来宾作业成功，镜像作业在容器刚启动时遭遇端口连接重置。调整为先探测容器内应用就绪，再从宿主验证端口。复测校验了同仓 main 分支的上述六个成功作业及产物校验值，确认 amd64 运行层无 Python、pip、Node.js，启动 Panel 并下载两种 Agent，完成 linux/amd64 和 linux/arm64 镜像构建。未运行 ARM64 镜像的完整服务回归，也未实测本地源码构建分支。手动验证未推送 GHCR、公开 GitHub Release 或改动 HK、JP 节点。
