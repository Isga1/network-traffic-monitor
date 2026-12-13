# P2.3 部署与发行记录

## P2.3.0 部署审查

0.7.10 的 Agent 已用 systemd、独立服务用户、虚拟环境和 current 链接。原安装器限 Ubuntu x86_64，先停服务后备份主库，无恢复事务，启动后仅检查进程状态。Panel 已有 Dockerfile、Compose 数据卷和下载白名单，缺少统一原生安装入口。WSS 节点不监听 HTTP，不能统一用端口探测。

仓库根 VERSION 定义候选版本，后端、Vite、安装脚本模板、发行清单和 Docker 构建共用。当前 0.8.0 为开发候选，打标签前不代表正式发布。npm 元数据随版本同步并测试。脚本模板由构建器渲染，使用发行包内的脚本。旧版安装目录保持不可变。升级不得自动将 v14 转为 v15。兼容范围以实机报告为准。

## P2.3.1 目录与服务账户

原生服务分别使用 monitor-agent 和 monitor-panel 账户。程序与虚拟环境在 /opt/monitor-{role}/releases 下，current 选中版本。账户仅可写 /var/lib/monitor-{role} 数据和独立运行时目录。日志由 journald 管理，不写入代码目录。Panel 只绑定本机 8765，由外部 HTTPS 反向代理转发。Panel 的 panel.env 指向独立管理员密码文件和随程序提供的下载包。Agent 新注册的令牌放在仅 root 可读的 credentials/token.env，由 systemd 注入。已有 agent.env 的令牌和 CA 路径不迁移，兼容旧部署。轮换后的身份仍以节点数据库为准。
