# P2.3 部署与发行记录

## P2.3.0 部署审查

0.7.10 的 Agent 已用 systemd、独立服务用户、虚拟环境和 current 链接。原安装器限 Ubuntu x86_64，先停服务后备份主库，无恢复事务，启动后仅检查进程状态。Panel 已有 Dockerfile、Compose 数据卷和下载白名单，缺少统一原生安装入口。WSS 节点不监听 HTTP，不能统一用端口探测。

仓库根 VERSION 定义候选版本，后端、Vite、安装脚本模板、发行清单和 Docker 构建共用。当前 0.8.0 为开发候选，打标签前不代表正式发布。npm 元数据随版本同步并测试。脚本模板由构建器渲染，使用发行包内的脚本。旧版安装目录保持不可变。升级不得自动将 v14 转为 v15。兼容范围以实机报告为准。

## P2.3.1 目录与服务账户

原生服务分别使用 monitor-agent 和 monitor-panel 账户。程序与虚拟环境在 /opt/monitor-{role}/releases 下，current 选中版本。账户仅可写 /var/lib/monitor-{role} 数据和独立运行时目录。日志由 journald 管理，不写入代码目录。Panel 只绑定本机 8765，由外部 HTTPS 反向代理转发。Panel 的 panel.env 指向独立管理员密码文件和随程序提供的下载包。Agent 新注册的令牌放在仅 root 可读的 credentials/token.env，由 systemd 注入。已有 agent.env 的令牌和 CA 路径不迁移，兼容旧部署。轮换后的身份仍以节点数据库为准。

## P2.3.2 停机备份和回滚

升级仅允许升至更高版本。先核验原生目录、私有备份父目录及空间。预留两份数据与配置容量，另留 1 GiB 或 15% 磁盘水位的较大值。拒绝特殊文件、符号链接、无法原子移回的挂载点和跨盘配置。systemd 停止服务后再次检查，复制完整数据目录、配置和旧服务单元到 /var/lib/monitor-{role}-backups 的私有子目录。在副本合并 WAL，执行 quick_check、foreign_key_check 和 schema 检查。备份不自动删除，需纳入运维容量预算。

切换后由服务用户运行已有的幂等迁移，等待应用 lifespan 启动完成并检查主进程 PID、版本、稳定存活和 schema。此项不保证远端 WSS 已连通。失败时停止候选进程，移走失败数据和配置，换回原目录、程序链接与服务单元，恢复此前运行状态。中断后保留 /opt/monitor-{role}/pending.json，排除故障后以 root 执行 python3 scripts/deployment.py agent recover 或对应的 panel 命令。恢复会回到停机时刻，升级期间应保持入口停写。此流程针对原生安装，未对 Docker 卷执行自动回滚。

本地覆盖成功迁移、模拟健康失败且原包丢失、配置变化、数据库损坏、低空间拒绝。Windows 测试模拟目录软链接覆盖和 POSIX 备份目录权限。Linux 真机、断电恢复和大库停机时间待 P2.3.8 验证。
