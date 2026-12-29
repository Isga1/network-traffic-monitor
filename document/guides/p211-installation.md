# P2.1.1 安装与运维

版本 0.6.0，SQLite v6。单 Panel 进程管理最多 50 个节点，保持 `--workers 1`；WSS 连接存在进程内，暂不支持多进程负载分配。

## Panel 准备

安装 requirements.txt、TShark 并构建 frontend。运行 `python scripts/legacy/build-agent-release.py`，生成 `artifacts/releases/` 内的版本包、校验文件与引导脚本。Docker 镜像构建时自动生成这些文件。

在受限目录保存至少 12 字符的管理员密码，设置 `PANEL_ADMIN_PASSWORD_FILE`。应用仅在启动时读取文件，数据库存 PBKDF2-SHA256 哈希；变更文件并重启会使旧会话失效。密码文件不进入 Git、镜像或发行包。默认只允许未配置认证时的本机开发访问；非回环 API 访问会返回 503。配置认证后，本机访问也要登录。

Linux 示例（证书与私钥由部署者准备）：

```bash
export MONITOR_MODE=panel
export MONITOR_DATA_DIR=/var/lib/monitor-panel
export PANEL_ADMIN_PASSWORD_FILE=/etc/monitor-panel/admin-password
export PANEL_PUBLIC_URL=https://monitor.example.com
export MONITOR_RELEASE_DIR=/opt/monitor-panel/artifacts/releases
python -m uvicorn backend.main:app --host 0.0.0.0 --port 443 --workers 1 \
  --ssl-certfile /etc/monitor-panel/tls.crt --ssl-keyfile /etc/monitor-panel/tls.key \
  --no-proxy-headers --ws-max-size 33570816
```

服务使用普通账户，授予绑定低端口所需权限，数据目录只供该账户读写。证书、私钥和密码文件权限单独收紧。反向代理部署时须同时转发 WebSocket Upgrade、保留外部 Host/Origin，并仅信任实际代理地址的转发头；不要把任意来源的代理头当作本机身份。

登录会话有效期 8 小时，Cookie 为 HttpOnly、SameSite=Strict，HTTPS 下启用 Secure。登录每个来源一分钟最多尝试 5 次。页面支持退出登录及会话到期后重新登录。浏览器会话与 Agent 机器身份相互独立。

## 新建 Linux Agent

1. 登录 Panel，打开“节点管理”，填写节点名称，点击“生成一键安装命令”。
2. 在 Ubuntu 24.04／26.04 LTS x86_64、apt、systemd 主机执行完整命令。需要 root 或 sudo；主机需能访问 Panel HTTPS、Ubuntu 软件源和 Python 包源。
3. 安装器下载并核对固定版本包及引导脚本的 SHA-256，检查低权限抓包能力，自动兑换一次性凭据，创建服务并上线。凭据 10 分钟有效、只能兑换一次；不要把含凭据的命令公开分享。
4. 在节点列表检查上线状态和版本；选择节点后即可采集、查包和配置存储策略。

无需 SCP 安装包、Agent 公网端口、独立域名或证书，也无需 SSH 隧道。出站连接使用 `backend.agent_daemon`，内存 ASGI 调用复用已有业务接口；此模式不启动 Uvicorn 监听。已有 HTTP 节点继续兼容，编辑 WSS 节点只修改名称，身份变更使用“轮换并验证凭据”。

服务账户为 `monitor-agent`，程序位于 `/opt/monitor-agent/current`，配置在 `/etc/monitor-agent/agent.env`，数据在 `/var/lib/monitor-agent`。长期令牌只在受限配置与本机数据库中保存，不返回浏览器。dumpcap 通过文件能力和 wireshark 组运行。存在 TShark AppArmor 配置时，仅追加服务数据目录的 site-local 读权限。

## TLS 与私有证书

受信任的公网证书使用系统 CA，不需要 Agent 单独配置证书。私有或自签名证书可设置 `PANEL_TLS_CERT` 为公开证书文件，`PANEL_TLS_PIN` 为 `sha256//BASE64` 格式的 SPKI 公钥指纹。安装命令先使用固定公钥校验引导和公开 CA 下载，再使用该 CA 校验包下载、注册与运行期 WSS 的主机名和证书链。下载不跟随重定向。

验收主机仅提供 IP，使用自签名 IP 证书和固定公钥。浏览器首次访问需信任该证书；正式部署可替换为受信任证书。该设置不关闭运行期 WSS 的 TLS 校验。更换私有 CA 时，应同步更新 Agent 的 `/etc/monitor-agent/panel-ca.pem` 并重启服务。

## 更新、排障与卸载

页面“更新与卸载”提供当前版本的更新命令。跨版本更新先准备环境，再停止旧服务、备份 SQLite、切换发行目录并重新启动；保留本机数据库、原包和凭据。同版本且内容一致的更新会跳过。旧 HTTP 安装更新后仍保留 HTTP 连接方式；若要改用 WSS，先卸载并保留数据，再用新的一次性命令登记。

安装失败时先检查终端输出。安装后可运行：

```bash
systemctl status monitor-agent --no-pager
journalctl -u monitor-agent -n 50 --no-pager
sudo /opt/monitor-agent/uninstall-agent.sh
```

默认卸载服务、配置与应用并保留数据。加 `--purge-data` 会删除该主机的全部 Agent 采集数据；面板上的登记由管理员单独删除。不要输出或提交 agent.env、数据库中的令牌与密码文件。

网络断开时采集继续在本地运行，未完成查询返回通道不可用；恢复网络后自动重连，重新查询历史。创建采集请求超时后沿用原 `request_id` 重试。服务重启默认不自动恢复采集；可在监控页面显式开启重启恢复和压力恢复，两项设置持久化到任务。

压力恢复每 5 秒检查一次。待尾段排空，连续两次通过磁盘、原包预算和元数据余量检查后恢复。磁盘恢复线取卷容量 18% 与清理线加采集余量中的较大值，详见[存储接口](../api/network-traffic-backend-api.md)。L2 压力恢复目标根据失败分段需求和近期写入量计算。重试退避为 10、20、40 秒，最高 300 秒，稳定运行 60 秒后清零。手动暂停、停止不会触发自动恢复。恢复会结束原缺口并记录自动恢复事件，曲线不会把缺口填成零。
