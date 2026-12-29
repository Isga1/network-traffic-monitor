# P2.1 Agent 安装与运维

版本：0.5.0。支持范围为 Ubuntu 24.04 / 26.04 LTS、x86_64、apt、systemd；本期实机验收使用用户提供的 **Ubuntu 26.04 LTS / Python 3.14 / TShark 4.6.4**。Ubuntu 24.04 的安装路径已实现，本次没有另行获得该发行版的干净主机实测记录。

## 构建和核验

在项目根目录执行：

```powershell
.venv/Scripts/python.exe scripts/legacy/build-agent-release.py
```

产物位于 `artifacts/releases/monitor-agent-0.5.0.tar.gz`，旁边生成 `.sha256` 文件。包内有 `VERSION`、逐文件 SHA-256 清单 `MANIFEST.json`、后端源码、锁定的直接依赖、安装器、卸载器及 systemd 单元；不包含运行数据、环境文件、测试凭据或前端依赖。

先审阅 [安装器](../../scripts/legacy/install-agent.sh)、[服务单元](../../scripts/deploy/monitor-agent.service) 和 [卸载器](../../scripts/legacy/uninstall-agent.sh)，通过可信渠道核对期望 SHA-256，再将包及校验文件复制到主机。安装器会再次验证整包与逐文件清单，并拒绝目录穿越、链接及版本不匹配。

```bash
sha256sum -c monitor-agent-0.5.0.tar.gz.sha256
tar -xOf monitor-agent-0.5.0.tar.gz scripts/install-agent.sh > install-agent.sh
less install-agent.sh
```

SHA-256 验证内容是否匹配可信期望值，不代替发布者身份签名。

## 本机面板与 SSH 通道

Panel 继续主动访问 Agent。本期 Panel 默认仅绑定 `127.0.0.1:8765`，尚未交付 P2.2 的面板认证。可在运行 Panel 的电脑建立通道：

```bash
ssh -N -L 127.0.0.1:9877:127.0.0.1:8766 -R 127.0.0.1:9876:127.0.0.1:8765 root@LINUX_HOST
```

远端 `127.0.0.1:9876` 通向本地 Panel，本地 `127.0.0.1:9877` 通向远端 Agent。无需开放未经认证的 Panel 或 Agent 明文端口到公网。已有受信任管理网络与 HTTPS 代理时，也可使用经过校验的 HTTPS Agent 地址。

在“节点管理 → Agent 安装与凭据”输入名称，生成 **10 分钟有效、只能兑换一次**的注册凭据。Panel 仅保存注册凭据散列。远端执行以下命令，将 `EXPECTED_SHA256` 替换为已核对的值；按提示交互输入短期注册凭据：

```bash
sudo bash install-agent.sh \
  --package ./monitor-agent-0.5.0.tar.gz \
  --sha256 EXPECTED_SHA256 \
  --panel http://127.0.0.1:9876 \
  --advertise http://127.0.0.1:9877
```

自动化场景可用 `--enrollment-file /root/enrollment`，文件必须为 root 所有且权限 0600。凭据不放在命令参数、公开脚本或 shell 历史中；兑换成功后删除短期凭据文件。注册成功会自动登记节点，长期独立 Agent 令牌只写入受限配置，不回显。

## 安装器执行内容

1. 检查 root/sudo、发行版、架构、apt、systemd、期望摘要和版本。
2. 安装 Python venv、TShark、dumpcap 与能力工具，创建无登录 shell 的 `monitor-agent` 服务账户，配置 `wireshark` 组及 dumpcap 的网络采集能力。
3. 如果系统对 TShark 启用 AppArmor，在发行版的 local include 中加入仅允许读取服务账户拥有的 `/var/lib/monitor-agent/captures/**` 的规则，保持发行版约束启用。
4. 以服务账户执行网卡查询、1 秒回环采集与真实 TShark 解析；依赖或权限不满足时，在消耗注册凭据前失败并给出检查方向。
5. 创建版本目录与 venv，兑换凭据，配置 `/etc/monitor-agent/agent.env`，启动仅监听回环地址的 systemd 服务。

程序目录为 `/opt/monitor-agent/releases/0.5.0`，`current` 指向该目录。数据位于 `/var/lib/monitor-agent`，默认 0700；数据库与抓包使用服务账户权限，`UMask=0077`。服务启用系统目录只读、私有临时目录和能力范围约束；dumpcap 的文件能力需要保留 `NoNewPrivileges=false`。

```bash
systemctl status monitor-agent
journalctl -u monitor-agent -n 50 --no-pager
systemctl restart monitor-agent
```

错误提示涉及 AppArmor 时，检查 `/etc/apparmor.d/local/monitor-agent-tshark` 和发行版 TShark profile 的 local include。安装器不会关闭全局 AppArmor。部分安装失败后可运行已放置的 `/opt/monitor-agent/uninstall-agent.sh` 清理应用，再重试。

## 轮换、保留数据重装及卸载

“节点管理 → Agent 安装与凭据 → 轮换并验证凭据”在后台生成新凭据、持久化待完成记录、请求 Agent 原子替换，再验证节点健康；响应丢失时可重试核实。旧凭据失效，新凭据保存在 Agent 数据库，重启后继续生效。

```bash
# 停止、取消开机启动、清理应用、配置、服务与本项目 AppArmor 扩展；保留数据。
sudo bash /opt/monitor-agent/uninstall-agent.sh

# 明确要求删除本项目全部运行数据时才使用：
sudo bash /opt/monitor-agent/uninstall-agent.sh --purge-data
```

卸载保留共享 Wireshark/Python 依赖以及用于数据归属的服务账户。重装前在 Panel 移除旧的同地址节点，重新生成注册凭据。安装器在保留的数据库中更新有效凭据，保留抓包、批次 ID、监控累计值和策略；不会自动恢复采集。若旧配置仍存在，安装器拒绝覆盖并提示先卸载。

## 配额与使用

“持续监控”中选择节点和网卡后启动；暂停或压力中断后，满足条件再手动恢复。默认每 10 秒或 16 MiB 轮转，队列 4 项，环形槽位 7 个，需先预留 **112 MiB**。配额虽然可配置得更小，但不足以预留整个写入环时，持续任务会暂停并说明容量不足；限时采集仍使用自身的有界预留。

“存储策略”分别展示 L0、L1、L2、L3 用量、异常保护用量、预留、数据库文件大小和磁盘水位。原包上限 5 GiB，截断长度上限 2,048 B。配额不能降低到当前文件及预留空间以下；先停止采集并清理原包。元数据配额不能低于当前元数据页面用量；可先缩短其保留目标并等待回收。

SQLite 带 dbstat 时按表/索引页面计量；缺少该模块时使用整库活跃页面的保守上界，页面会说明 L2/L3 两项不可相加。此计量包含溢出页面，避免按固定行宽低估容量。数据库主文件及 WAL 的物理占用另外受磁盘水位监测，回收产生的空闲页面可由 SQLite 复用。

自动原包回收保留未过期的包元数据与会话；没有原包时协议树/Hex 返回 410。L1 显示真实保留长度，同时提供原始捕获长度，流量字节数始终使用原始帧长。手动“清理原包”沿用 P2.0 的显式语义，也清理逐包索引，但保留会话、聚合和告警。

参考：[dumpcap 文件轮转与闭合通知](https://www.wireshark.org/docs/man-pages/dumpcap.html)、[TShark 读取压缩抓包](https://www.wireshark.org/docs/man-pages/tshark.html)。实际构建还须包含 Zstd 支持；本期 Windows 与 Linux 实机均已验证。
