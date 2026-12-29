# P2.3 部署与发行记录

0.8.0 已发布。0.8.1 候选的安装前置条件、架构和 ECS 实测结果见[多系统兼容性记录](../guides/p23-platforms.md)。以下为各阶段执行时的版本和测试范围。

## P2.3.0 部署审查

0.7.10 的 Agent 已用 systemd、独立服务用户、虚拟环境和 current 链接。原安装器限 Ubuntu x86_64，先停服务后备份主库，无恢复事务，启动后仅检查进程状态。Panel 已有 Dockerfile、Compose 数据卷和下载白名单，缺少统一原生安装入口。WSS 节点不监听 HTTP，不能统一用端口探测。

仓库根 VERSION 定义候选版本，后端、Vite、安装脚本模板、发行清单和 Docker 构建共用。当前 0.8.0 为开发候选，打标签前不代表正式发布。npm 元数据随版本同步并测试。脚本模板由构建器渲染，使用发行包内的脚本。旧版安装目录保持不可变。升级不得自动将 v14 转为 v15。兼容范围以实机报告为准。

## P2.3.1 目录与服务账户

原生服务分别使用 monitor-agent 和 monitor-panel 账户。程序与虚拟环境在 /opt/monitor-{role}/releases 下，current 选中版本。账户仅可写 /var/lib/monitor-{role} 数据和独立运行时目录。日志由 journald 管理，不写入代码目录。Panel 只绑定本机 8765，由外部 HTTPS 反向代理转发。Panel 的 panel.env 指向独立管理员密码文件和随程序提供的下载包。Agent 新注册的令牌放在仅 root 可读的 credentials/token.env，由 systemd 注入。已有 agent.env 的令牌和 CA 路径不迁移，兼容旧部署。轮换后的身份仍以节点数据库为准。

## P2.3.2 停机备份和回滚

升级仅允许升至更高版本。先核验原生目录、私有备份父目录及空间。预留两份数据与配置容量，另留 1 GiB 或 15% 磁盘水位的较大值。拒绝特殊文件、符号链接、无法原子移回的挂载点和跨盘配置。systemd 停止服务后再次检查，复制完整数据目录、配置和旧服务单元到 /var/lib/monitor-{role}-backups 的私有子目录。在副本合并 WAL，执行 quick_check、foreign_key_check 和 schema 检查。备份不自动删除，需纳入运维容量预算。

切换后由服务用户运行已有的幂等迁移，等待应用 lifespan 启动完成并检查主进程 PID、版本、稳定存活和 schema。此项不保证远端 WSS 已连通。失败时停止候选进程，移走失败数据和配置，换回原目录、程序链接与服务单元，恢复此前运行状态。中断后保留 /opt/monitor-{role}/pending.json，排除故障后以 root 执行 python3 scripts/deploy/deployment.py agent recover 或对应的 panel 命令。恢复会回到停机时刻，升级期间应保持入口停写。此流程针对原生安装，未对 Docker 卷执行自动回滚。

本地覆盖成功迁移、模拟健康失败且原包丢失、配置变化、数据库损坏、低空间拒绝。Windows 测试模拟目录软链接覆盖和 POSIX 备份目录权限。Linux 真机、断电恢复和大库停机时间待 P2.3.8 验证。

## P2.3.3 统一原生安装入口

先在 frontend 下执行 npm ci 和 npm run build，再在仓库根目录运行以下命令。用可信渠道核对安装入口与发行物摘要。使用构建输出的 install.sh，不直接运行带版本占位符的源码模板。

```bash
python scripts/legacy/build-agent-release.py --with-panel --output artifacts/p23-release
cd artifacts/p23-release
sha256sum -c monitor-panel-0.8.0.tar.gz.sha256
sudo bash install.sh --role panel --package monitor-panel-0.8.0.tar.gz --sha256 "$PANEL_SHA" \
  --password-file /root/panel-password --panel https://monitor.example.org
sudo bash install.sh --role agent --package monitor-agent-0.8.0.tar.gz --sha256 "$AGENT_SHA" \
  --panel https://monitor.example.org --enrollment-file /root/enrollment
```

PANEL_SHA 和 AGENT_SHA 为对应的可信 SHA-256。首次安装密码文件和注册文件须 root 所有且权限 0600。Panel 管理密码长度为 12 至 1024 字符。Agent 也可由面板提供引导命令。升级使用新版发行包、相应摘要和 --upgrade，沿用配置。相同版本重复安装核查清单与运行状态。中断时用 python3 /opt/monitor-agent/deployment.py agent recover 恢复，Panel 对应替换角色与路径。恢复前不得同时运行其他维护操作。

卸载使用 sudo bash install.sh --role agent --uninstall 或 panel 对应命令。默认保留配置、凭据、数据和服务账户，可重新安装。另加 --purge-data 会删除该角色配置和数据，不删除独立备份或系统共享依赖。旧版本随包附带的卸载器语义不同，执行前请核对版本。

当前入口支持检查 Debian 12/13、Ubuntu 22.04/24.04/26.04 上的 systemd、apt、x86_64 和 aarch64。依赖 Python 与 TShark 等系统软件，实际发行版兼容性待验证。发行包测试验证包角色、逐文件清单、内嵌脚本语法及 Panel 携带的 Agent 下载包。原生运行记录见 P2.3.8。

## P2.3.4 Actions 和 Release

分支推送、PR 和手动 CI 使用只读权限构建。仅文档的分支推送跳过。CI 上传 native-bundles 保留五天。推送与 VERSION 一致的 vX.Y.Z 标签才会执行发布，复用同一套 CI 产物，校验 SHA256SUMS 后由独立发布任务使用仓库令牌创建 Release。不需要把云凭据交给 CI。仅提交工作流不发布版本。

## P2.3.5 双架构 Agent

每次构建同时生成 monitor-agent-版本-linux-amd64.tar.gz 和 monitor-agent-版本-linux-arm64.tar.gz，另保留原通用包。Panel 发行物打包同一组 Agent 文件。清单声明目标架构，安装器将 uname -m 映射为 amd64 或 arm64，拒绝交叉安装。当前为在线安装的 Python 源码发行物，目标机安装自身架构的系统工具和 Python 依赖，未捆绑解释器。测试在两个方向验证接受匹配包、拒绝错包。原生机器的依赖可用性另行验证。

## P2.3.6 Panel 镜像

release.yml 在标签验证和测试后调用 docker.yml，先校验本地 amd64 镜像、后端导入与两个 Agent 包，再发布 linux/amd64、linux/arm64 的版本标签和 latest。目标为 ghcr.io/isga1/network-traffic-monitor/panel。仅镜像作业有 packages:write，手工运行 docker.yml 只验证构建。首次发布需复核 GHCR 包可见性。镜像发布和 GitHub Release 为两个独立操作，后者失败时检查已有镜像再重试。使用现有 /app/data 卷及外部密码文件配置。

## P2.3.7 面板分发

现有安装、升级命令携带可用架构各自的 SHA-256。引导脚本识别目标主机架构，按白名单下载，先核对摘要再提取。若只构建了部分架构则拒绝缺失项。仅有旧通用包时保持旧命令格式。Agent 无需仓库访问令牌。安装命令含一次性注册信息，升级命令不包含该信息。保留现有 TLS 校验和 WSS 注册流程。

## P2.3.8 兼容验收进展

compatibility.yml 仅允许在 main 手动触发，先用 GitHub 托管的独立 Ubuntu 22.04 和 24.04 runner 验证原生安装。scripts/verify/verify-native.sh 仅用于全新可销毁主机，检测已有程序、配置、数据和服务单元时拒绝运行。脚本用本机回环和一次性测试证书验证 HTTPS 注册、WSS 连接和 Panel 重启后的重连。Ubuntu 24.04 另从固定提交 aef9a81 构建旧版 Agent，Ubuntu 22.04 直接安装候选版。公网反向代理、ECS 抢占式实例、不同架构和其他发行版分别验收。

### 2026-12-14 阶段验收

- [GitHub CI](https://github.com/Isga1/network-traffic-monitor/actions/runs/49156293192) 已验证 Python 和前端回归、安装包构建与校验。[Panel 镜像手动构建](https://github.com/Isga1/network-traffic-monitor/actions/runs/49155550282) 已通过 amd64 运行检查及 amd64、arm64 双平台构建。未发布镜像，未创建版本标签或正式 Release。
- 两个 Ubuntu 版本首次均在安装系统用户组时失败。原因是读取 /etc/os-release 覆盖了安装器的 NAME。已改为 SERVICE_NAME。[22.04 和 24.04 复测](https://github.com/Isga1/network-traffic-monitor/actions/runs/49156012828) 均通过安装、回环连接、重复安装、保留配置和数据后重装、显式清理。
- [原生失败回滚和切换](https://github.com/Isga1/network-traffic-monitor/actions/runs/49156298283) 在两个版本均通过。使用同一份程序的两个合成版本目录。先给候选单元注入失败的 ExecStartPre，核对程序链接、服务健康、原包目录探针及节点连接，再切换至可启动的候选，复核配置摘要和连接。此项没有验证真实旧发行版升级。另有本地用例验证先恢复数据、尚未恢复配置时再次中断的恢复能力。
- 本地 Windows 后端启用真实回环与 dbstat 的全量回归通过 176 项，新增恢复中断用例后部署专项 9 项通过。前端构建和 13 项单元测试通过。浏览器回归通过 40 项，缺少本地 GeoIP 数据库的 1 项条件跳过。候选文件和 SHA256SUMS 在本地 artifacts/p23-release。仅供验证，正式分发应使用标签工作流产生的同一组文件和摘要。
- 暂未创建或改变任何 ECS。后续只在美国硅谷使用指定的 ecs.e-c2m1.large、ecs.c8y.small 抢占式实例，系统盘固定 20 GiB。按[工作计划](../plans/next-iteration-workplan.md)在创建请求中写入 60 分钟自动释放时间并核验，验收完成立即释放。抢占式实例保护时长与自动释放时间是两个独立参数。

### 原生采集与升级排障

- [22.04 受限进程对照](https://github.com/Isga1/network-traffic-monitor/actions/runs/49160703287) 中，runuser 探测成功，systemd 249 下 Agent 进程 NoNewPrivs 为 1，CapEff 为零。相同权限边界的临时服务复现了 dumpcap 打开 lo 权限不足。systemd 在非特权进程应用 seccomp 时可能强制启用该标志，见 [v249 源码](https://github.com/systemd/systemd/blob/v249/src/core/execute.c#L1328-L1350)。
- 安装器改用候选单元的服务账户和隔离设置执行回环探测。仅当报权限错误且实测 NoNewPrivs 为 1 时，提示并从待安装 Agent 单元移除 RestrictSUIDSGID、RestrictAddressFamilies 和 LockPersonality，重新验证采集。该兼容路径减少了三项沙箱限制，仍保留非 root 账户、只读系统、私有临时目录和能力上限，未给 Python 进程添加环境能力。第二次探测失败则中止。Panel 单元不变。
- [采集成功后卡在 analyzing 的记录](https://github.com/Isga1/network-traffic-monitor/actions/runs/49161291050) 显示两个状态表都未更新，调用栈指向 L2 写入结束后首次读取页面计数。Python 3.10 对共享写连接执行 set_authorizer(None) 会导致后续 SQL 失败。[Python 文档](https://docs.python.org/3.11/library/sqlite3.html#sqlite3.Connection.set_authorizer) 记录了从 3.11 才支持 None。3.10 现在仅在计量块退出时换回允许普通操作的回调。计量期间仍拒绝非授权表写入，保留事务内硬配额校验。另兼容旧版 sqlite3 缺失的异常码属性。

### 68618d0 复测结果

[常规 CI](https://github.com/Isga1/network-traffic-monitor/actions/runs/49198024839) 和 [原生兼容性](https://github.com/Isga1/network-traffic-monitor/actions/runs/49198034569) 均通过。两台均为 GitHub 托管的 amd64 一次性 runner。

| 系统 | 升级前 | 候选版与恢复 |
| --- | --- | --- |
| [Ubuntu 22.04](https://github.com/Isga1/network-traffic-monitor/actions/runs/49198034569/job/151348653647) | 全新安装 0.8.0 和同版本重复安装 | 通过 |
| [Ubuntu 24.04](https://github.com/Isga1/network-traffic-monitor/actions/runs/49198034569/job/151348653972) | 从 aef9a81 构建并安装 0.7.10 Agent，采集后升级至 0.8.0 | 通过 |

两组都使用候选 Panel。先验证 HTTPS 注册及 WSS 上线，在 lo 采集测试进程产生的 12 个 UDP 报文，安装候选后重新查询，确认 Python 进程账户为 monitor-agent 且 CapEff 为零。重启 Panel 验证自动重连，另采集 12 个报文。对 Agent 注入启动失败并回滚、成功切换合成版本、卸载保留数据再重装后，分别查询两批数据，核对节点、批次、帧号、时间戳及逐帧原始字节 SHA-256。最后验证显式清理。

该结果不覆盖整机重启、长期轮转、大库迁移、跨主机网络或 ARM 原生运行。阿里云验收尚未开始。尚无可从当前终端直接调用的阿里云会话，未下单，也未改动任何现存实例。

### 扩展兼容性矩阵

在 Actions 中手动运行 Native compatibility，platform 可选 amd64、arm64 或 ubuntu26。前两组各测 22.04 和 24.04，最后一组测试 26.04 双架构。每次用 uname 校验机器架构，安装本机对应的 Agent 包。Debian VM compatibility 仅在 GitHub 托管的 x86_64 runner 上运行，使用 KVM 启动经 Debian SHA512SUMS 校验的 genericcloud 镜像，分配 2 vCPU、2 GiB 内存和 20 GiB 虚拟盘。SSH 转发只绑定本机，使用本次生成的主机密钥和客户端密钥，工作流退出时停止来宾并移除临时文件。

| 环境 | 安装与采集 | systemd 兼容路径 | 首轮通过任务日志跨度 |
| --- | --- | --- | ---: |
| [Ubuntu 22.04 arm64](https://github.com/Isga1/network-traffic-monitor/actions/runs/49204546687/job/151369660743) | 通过 | 启用 | 150 秒 |
| [Ubuntu 24.04 arm64](https://github.com/Isga1/network-traffic-monitor/actions/runs/49204546687/job/151369660398) | 通过 | 未触发 | 138 秒 |
| [Ubuntu 26.04 amd64](https://github.com/Isga1/network-traffic-monitor/actions/runs/49204833764/job/151370567853) | 通过 | 未触发 | 152 秒 |
| [Ubuntu 26.04 arm64](https://github.com/Isga1/network-traffic-monitor/actions/runs/49204833764/job/151370567575) | 通过 | 未触发 | 128 秒 |
| [Debian 12 amd64](https://github.com/Isga1/network-traffic-monitor/actions/runs/49204759759/job/151370326854) | 通过 | 启用 | 202 秒 |
| [Debian 13 amd64](https://github.com/Isga1/network-traffic-monitor/actions/runs/49204759759/job/151370326503) | 通过 | 未触发 | 167 秒 |

以上六个任务均从 0.8.0 候选版全新安装开始，每个任务完成 10 次每批 12 帧的校验，覆盖两批数据、Panel 重启、WSS 重连、合成版本失败回滚和切换、保留重装及显式清理。时间取自每个任务首尾日志时间戳，包含构建和环境准备，费用以 GitHub 账单为准。未创建 ECS，无需释放云资源。未验证 Debian arm64、RPM 系发行版、跨机链路或云盘性能。

[常规 CI 曾在容量回收测试失败](https://github.com/Isga1/network-traffic-monitor/actions/runs/49204715198)。线程池可能在提交线程尚未退出调度锁时开始执行校准。测试现在暂停在扫描入口，验证锁在等待扫描结果前能于 1 秒内释放，继续核对回收批次、配额、租约和事件数量。仅调整测试同步，未修改运行时锁策略和请求超时。

### 持续采集实测

[修正后的常规 CI](https://github.com/Isga1/network-traffic-monitor/actions/runs/49205185997) 后端通过 172 项，按环境条件跳过 6 项。新增手动工作流 Live loopback acceptance 在 Ubuntu 24.04 使用普通账户和 wireshark 组，向本机临时 UDP 端口发送测试报文。校验定时停止与主动停止、按时长和大小连续轮转、空闲时段与暂停恢复、紧凑存储下的两种轮转。要求 JUnit 报告恰有 6 项且没有跳过。

[amd64](https://github.com/Isga1/network-traffic-monitor/actions/runs/49205722885/job/151373524909) 通过 6 项，耗时 39.42 秒。[arm64](https://github.com/Isga1/network-traffic-monitor/actions/runs/49205722885/job/151373524640) 通过 6 项，耗时 38.47 秒。这组测试使用源码和独立临时库，覆盖短周期正确性。持续满配额压力下的稳定性需要更长时间的负载试验。

### 整机重启验收方法

仅在脚本启动的 KVM 来宾内测试。保留重装完成后的两个报文批次与临时证书，记录 Linux boot_id，通过预置主机公钥验证的本机 SSH 连接在来宾内安排重启。再次连入后必须确认 boot_id 变化，检查两个 systemd 单元已启用、主进程就绪标记与版本一致。测试代码只恢复临时 TLS 转发器，不手动启动 Panel 或 Agent。重新校验两批原始报文，再采集新批次并执行显式清理。

[首次重启任务已取消](https://github.com/Isga1/network-traffic-monitor/actions/runs/49205312789)。保留数据重装成功后，测试代理监听进程退出，仍有活动的 WSS 转发子进程继承 SSH 输出管道。后续将代理标准输入重定向到 /dev/null，输出写入仅来宾可读的临时文件，并记录重启前后的阶段标志。

[修正后复测](https://github.com/Isga1/network-traffic-monitor/actions/runs/49206116731) 和 [常规 CI](https://github.com/Isga1/network-traffic-monitor/actions/runs/49206109718) 均通过。从 Guest prepared for reboot 到 Guest reboot 验收标志，[Debian 12](https://github.com/Isga1/network-traffic-monitor/actions/runs/49206116731/job/151374782404) 用时约 42 秒，[Debian 13](https://github.com/Isga1/network-traffic-monitor/actions/runs/49206116731/job/151374781842) 用时约 39 秒。该区间包括等待重启、启动、自启检查、重连、逐帧查询和新采集。两个任务都记录了启动 ID 变化和最终清理成功。
