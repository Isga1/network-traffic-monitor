# 0.8.1 候选版多系统部署

[安装、升级、备份与回滚](../delivery/p23-delivery.md)的角色参数、目录和数据保留约定不变。下载时选择同一版本的 install.sh、软件包和校验清单，核对可信 SHA-256。原生安装需要 root 权限和在线系统仓库、PyPI 访问。旧版 0.8.0 的安装器没有这些新路径。仅凭架构检查通过不能推断系统已通过验收。

## 安装准备

- Debian 12/13 和 Ubuntu 22.04、24.04、26.04 继续使用 APT 与 systemd。
- Rocky Linux 和 AlmaLinux 9、Alibaba Cloud Linux 3 使用 DNF 安装 Python 3.11，Rocky 和 AlmaLinux 10 使用 Python 3.12。Fedora 采用 Python 3.13，已选 Fedora 44 验收。系统 Python 和 DNF 的解释器保持原样。恢复中断的升级时，在企业版 9 和 Alibaba Cloud Linux 3 使用 python3.11 执行 deployment.py，避免使用旧系统解释器。
- RPM 发行版需要 wireshark-cli、iproute、libcap 等包，安装器自动安装。旧 SQLite 缺少 RETURNING 和 MATERIALIZED 时，在临时目录下载 [SQLite 3.55.0 官方源码](https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip)，按固定 SHA3-256 校验并用 GCC 编译到该版本的虚拟环境。需要能访问 www.sqlite.org，校验失败即中止。首次安装和保留数据后重装会增加编译时间。宿主机 SQLite 不变。
- EL9 和 Alibaba Cloud Linux 3 会给服务设置 MONITOR_STREAM_ZSTD=1。原始文件变为 .zst 后，应用通过管道向 TShark 提供流式解压数据。原文件、配额和文件租约沿用原有逻辑。针对 1,379 帧样本验证完整分析、单帧回源、协议树和字节。若系统 TShark 太旧，不建议绕开安装器直接启动。
- Alpine 使用 musl 和 OpenRC。需要启用与系统版本一致的 main 和 community 仓库，先执行 `apk add --no-cache bash curl ca-certificates tar`，以 root 运行 Bash 安装入口。安装器会安装 Python、virtualenv、捕获工具和编译依赖。默认镜像若缺少 sudo，请去掉示例中的 sudo。使用 `rc-service monitor-agent status` 和 `rc-service monitor-panel status` 查询服务。服务注册到 default 运行级别，启动器按键值读取受保护的配置，切换用户组和服务用户后才运行后端。OpenRC 没有复刻 systemd 的文件系统沙箱。
- Agent 依靠 dumpcap 文件能力和 wireshark 组。Alibaba Cloud Linux 3 旧版 systemd-run 不接受部分瞬态属性，改用 /run 下的一次性服务执行等价探测。仅在检测到强制 NoNewPrivs 且服务采集因权限失败时，候选单元按[既有兼容规则](../delivery/p23-delivery.md)移除三项限制并复测。未要求关闭 SELinux 或 AppArmor。

## 测试方法

手动工作流 Distribution compatibility 在 GitHub 托管临时主机中使用目标发行版用户空间，Debian 选择原生 ARM64，其他组选择 amd64。systemd 容器需要独立可写 cgroup，验收使用一次性托管运行器内的特权容器，不挂载宿主目录，不映射端口。Alpine 仅增加 NET_ADMIN 并运行 OpenRC。容器结果不代表验证了目标内核、自启或云盘。

ECS 使用硅谷 us-west-1a 官方公共镜像。ARM64 仅 ecs.c8y.small，amd64 仅 ecs.e-c2m1.large。所有实例均为抢占式、20 GiB ESSD、按流量计费，自动释放时间在创建请求里指定为约 60 分钟后，创建后回读核对。每批独立安全组，无公网入站授权。云助手将校验过的包传送到本次新实例，执行 scripts/verify/verify-native.sh。没有将仓库凭据或 RAM 密钥放到测试主机。验证完成按创建返回的 ID 和本次四项标签核验身份并提前释放。

每个用例在同一台主机上安装 Panel、Agent，用临时证书验证 HTTPS 注册、WSS、Panel 重启和重连。仅向本机回环发送测试报文。两批各 12 帧，按节点、批次、帧号、时间戳与原始字节摘要校验，包含重复安装、失败回滚、合成版本切换、保留重装和显式卸载。未在这些新系统上验证跨公网通信、真实旧版升级、长期满盘运行或整机重启。

## 2026-12-14 兼容性结论

| 优先级 | 系统 | 已验证架构 | 验收证据 |
| --- | --- | --- | --- |
| P0 | Debian 12.15、13.8 | arm64 | [原生 ARM64 容器](https://github.com/Isga1/network-traffic-monitor/actions/runs/49298589491)及硅谷 ECS 均通过 |
| P1 | Rocky Linux 9.9、AlmaLinux 9.9 | amd64 | [容器](https://github.com/Isga1/network-traffic-monitor/actions/runs/49302712408)及硅谷 ECS 均通过 |
| P1 | Alibaba Cloud Linux 3.2104 U14.2 | amd64 | 官方 ECS 通过。托管 runner 的[容器任务](https://github.com/Isga1/network-traffic-monitor/actions/runs/49299407123)在安装 DNF 依赖时超时 |
| P2 | Rocky Linux 10.3、AlmaLinux 10.3 | amd64 | [容器](https://github.com/Isga1/network-traffic-monitor/actions/runs/49300070312)及硅谷 ECS 均通过 |
| P2 | Fedora 44 | amd64 | [容器](https://github.com/Isga1/network-traffic-monitor/actions/runs/49300070312)及硅谷 ECS 均通过 |
| P3 | Alpine 3.23 | amd64 | [musl 与 OpenRC 容器](https://github.com/Isga1/network-traffic-monitor/actions/runs/49303800308)通过，硅谷未查到匹配的官方公共镜像，未做 ECS 开机测试 |

[最终代码 CI](https://github.com/Isga1/network-traffic-monitor/actions/runs/49303790845) 通过。新系统测试覆盖表中指定版本和架构。发行包中允许选择的其他小版本、架构仍待验证。

### 实测问题与处理

1. 首轮 ARM64 容器在 systemd 初始化前访问总线失败。改为等待运行状态并验证后续服务和 RPC。
2. 精简 RPM 系统缺少 cmp。安装器明确安装 diffutils，同版本安装先比对清单，避免重复改变服务文件。Fedora 使用系统 python3-pip 包。
3. [EL9 原包查询错误](https://github.com/Isga1/network-traffic-monitor/actions/runs/49302030457)在压缩后出现，系统 TShark 无法直接识别 .pcapng.zst。Alibaba Cloud Linux 3 的 Wireshark 2.6.2 也复现。流式解压后原包校验通过，未调整压缩策略或查询超时。
4. Alpine 健康检查改用服务状态、就绪标记、进程 UID 和解释器命令行，不依赖读取其他用户的 /proc/PID/exe。测试容器增加子进程回收。启动服务时关闭安装锁描述符，防止监督进程长期持锁阻塞后续卸载。

### 硅谷开机及释放记录

以下为 2026-12-14 的 UTC 时间。用创建请求返回实例 ID 的时刻至首次确认该 ID 已不存在的时刻估计占用秒数。仅显示 RunId 和公共镜像，实例 ID、安全组 ID 及逐项输出留在本地 artifacts/p23-cli 对应 RunId 的日志中。

| RunId | 官方镜像 | 创建 | 确认释放 | 秒 | 结果 |
| --- | --- | --- | --- | ---: | --- |
| 4c18323b001b | debian_12_15_arm64_20G_alibase_20261123.vhd | 13:42:24 | 13:43:47 | 83 | 脚本传输失败 |
| 4c18323b001b | debian_13_8_arm64_20G_alibase_20261126.vhd | 13:42:27 | 13:43:38 | 71 | 脚本传输失败 |
| 1f9032e37aad | debian_12_15_arm64_20G_alibase_20261123.vhd | 13:44:36 | 13:48:01 | 205 | 通过 |
| 1f9032e37aad | debian_13_8_arm64_20G_alibase_20261126.vhd | 13:44:38 | 13:47:40 | 182 | 通过 |
| 4bb02f3e7c89 | aliyun_3_x64_20G_alibase_20261206.vhd | 13:48:57 | 13:52:18 | 201 | 瞬态单元不兼容 |
| 4bb02f3e7c89 | rockylinux_9_9_x64_20G_alibase_20261126.vhd | 13:48:59 | 13:52:41 | 222 | 压缩后查询失败 |
| 5794c5e8259b | aliyun_3_x64_20G_alibase_20261206.vhd | 13:53:48 | 13:57:53 | 245 | 压缩后查询失败 |
| 5794c5e8259b | almalinux_9_9_x64_20G_alibase_20261126.vhd | 13:53:51 | 13:57:32 | 221 | 压缩后查询失败 |
| b110e9481e54 | aliyun_3_x64_20G_alibase_20261206.vhd | 13:58:26 | 14:04:03 | 337 | 通过 |
| b110e9481e54 | rockylinux_9_9_x64_20G_alibase_20261126.vhd | 13:58:28 | 14:03:53 | 325 | 通过 |
| 82283087a101 | almalinux_9_9_x64_20G_alibase_20261126.vhd | 13:59:54 | 14:05:15 | 321 | 通过 |
| 82283087a101 | rockylinux_10_3_x64_20G_alibase_20261126.vhd | 13:59:57 | 14:03:26 | 209 | 通过 |
| fef13a628387 | almalinux_10_3_x64_20G_alibase_20261126.vhd | 14:04:11 | 14:07:30 | 199 | 通过 |
| fef13a628387 | fedora_44_x64_20G_alibase_20261124.vhd | 14:04:13 | 14:07:50 | 217 | 通过 |

含重试共创建 14 台，每种目标镜像最终各成功一次。累计约 50.6 实例分钟。8 个临时安全组均已删除，其中一个在首次请求参数校验未通过时就已回收。释放后按 ID 查询 14 台实例和 8 个临时安全组，剩余数量均为 0。逐盘核查 14 块系统盘和关联快照，剩余数量均为 0。未申请独立弹性 IP。上述时长不是账单金额，抢占价格、系统盘及流量费用以阿里云实际结算为准。

Debian ARM64 的通过记录来自首轮 Debian 候选包，RPM 实机通过记录来自流式解压修复后的候选包。此后仅变更 OpenRC、测试和文档，未为最终打包文件重新运行整个 ECS 矩阵。最终本地包和 SHA256SUMS 位于 artifacts/p23-081，未自动发布标签。
