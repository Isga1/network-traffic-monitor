# OneFile 发布与原生安装

从 0.9.3 起，GitHub Release 上传四个 Linux OneFile 程序，分别覆盖 Panel 和 Agent 的 amd64、arm64。GitHub 按标签生成源码 ZIP 和 tar.gz。SHA-256 和构建身份继续用于 CI 验证，源码安装兼容性测试继续使用 `scripts/legacy/`。OneFile Panel 与 Panel Docker 镜像只包含 Panel 所需的运行文件。

## 安装与更新

进入 [GitHub Releases](https://github.com/Isga1/network-traffic-monitor/releases)，下载目标版本的源码并解压。使用目标版本源码中的脚本。

```bash
# 新装 Panel，按提示配置监听地址、端口和管理员密码
sudo bash scripts/install.sh --role panel --lang zh

# 已安装的 Panel 或 Agent 更新到最新正式版
sudo monitorctl --role panel update
sudo monitorctl --role agent update

# 从源码入口把旧版 systemd 服务迁移到指定 OneFile 版本
sudo bash scripts/update.sh --role panel --version 0.9.3
```

脚本根据主机架构从 GitHub Release 下载 OneFile。传入 `--version` 可以固定版本。默认使用 GitHub HTTPS，只有独立取得了可信摘要时才使用 `--sha256` 做额外校验。自建下载镜像必须使用 HTTPS、显式版本和可信 SHA-256。

私有仓库可以先给执行脚本的用户配置有权读取仓库的 GitHub CLI。以上命令通过 `sudo` 运行，因此自动下载使用的是 root 运行环境中的 `gh`。也可以用已有访问权限的账号通过 `gh release download` 或浏览器取得源码和对应架构的程序，再离线传给脚本。

```bash
sudo bash scripts/install.sh --role panel --package ./monitor-panel-linux-amd64
sudo bash scripts/update.sh --role panel --package ./monitor-panel-linux-amd64
```

Agent 从 Panel 的节点管理获取一次性注册命令，该命令按 Panel 对应的版本从 GitHub 获取脚本与程序。离线环境下也可使用源码中的 `install.sh --role agent --package … --panel … --enrollment-file …`，其中凭据文件只有 root 可读。远程 Agent 使用可访问的 HTTPS Panel 地址，原生 Panel 的同机 Agent 可以使用回环 HTTP。更新使用既有节点身份。已有数据、备份和 SQLite 架构继续按原有事务和回滚流程处理。

## 监听与端口

| `--host` | 监听范围 |
| --- | --- |
| `127.0.0.1` / `::1` | 单协议回环 |
| `dual` | IPv4 与 IPv6 回环 |
| `0.0.0.0` / `::` | 单协议所有接口 |
| `dual-any` | IPv4 与 IPv6 所有接口 |
| 其他 IP | 指定接口地址 |

全新安装默认 `127.0.0.1:8765`。双栈模式需要宿主机启用 IPv6，任一家族绑定失败都会中止配置。IPv6 URL 中的地址使用方括号。对外提供服务时可将 Panel 保留在回环，通过 HTTPS 反向代理访问。

原生 Panel 服务使用专用非 root 用户，systemd 仅给 Panel 服务授予 `CAP_NET_BIND_SERVICE`，支持配置 1 至 1023 的低端口，例如 `sudo monitorctl --role panel configure --host dual --port 80`。端口仍须可用，地址和端口验证失败时回滚到之前的配置。旧 unit 先运行新版更新脚本再配置低端口。Docker 部署通常使用 `-p 80:8000` 映射宿主机低端口。

## 日常管理

安装或更新成功后，`monitorctl` 持久注册在 `/usr/local/bin/monitorctl`。同时安装 Panel 和 Agent 时，交互菜单可选择服务，命令模式使用 `--role` 指定角色。

```bash
sudo monitorctl
sudo monitorctl language zh
sudo monitorctl --role agent status
sudo monitorctl --role agent logs
sudo monitorctl --role panel backups
sudo monitorctl --role agent uninstall
```

交互终端显示彩色标题和英文或中文菜单。可用 `NO_COLOR=1` 禁用颜色。`monitorctl --lang en|zh` 临时切换，`monitorctl language en|zh` 保存为系统默认。安装或更新时显式提供的 `--lang` 也会保存到 `/etc/monitorctl.lang`。卸载默认保留配置、数据和独立备份。要删除配置和数据，显式运行 `monitorctl --role agent uninstall --purge-data --confirm`。卸载后仍可使用管理命令管理其他已安装角色。


## CA 信任与 Cloudflare

两个架构的 OneFile 仍在原生 Ubuntu runner 上构建，打包在 glibc 2.28 的 manylinux 环境中完成，以兼容 Rocky Linux 9 等使用较早 glibc 的部署目标。发布流水线在 Rocky Linux 9 容器中直接验证产物及 CA 选择。 [PyInstaller 的 Linux 兼容说明](https://pyinstaller.org/en/stable/usage.html#making-gnu-linux-apps-forward-compatible) [manylinux 构建基线](https://github.com/pypa/manylinux#manylinux_2_28-almalinux-8-based)

从 0.10.0 起，OneFile HTTPS 客户端读取部署主机的信任库。Rocky Linux、AlmaLinux 和其他 RPM 系发行版使用系统 CA 包，Debian、Ubuntu 和 Alpine 使用各自的常规路径。请在部署机安装 `ca-certificates`。如使用私有 CA，可通过发行版的信任库管理命令安装，也可给 Agent 安装或配置命令提供 `--ca-file`。该参数优先于系统 CA，适用于注册、身份验证和后续 WSS 连接。 [Red Hat 系统信任库文档](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/securing_networks/planning-and-implementing-tls_securing-networks)

当 Panel 浏览器请求收到 Cloudflare 质询，登录页会提供回首页验证的入口。验证后手动重试刚才的操作。使用 SPA 且只在 API 请求上触发质询时，可由站点管理员配置 Cloudflare 支持的浏览器预验证。 [Cloudflare 质询响应](https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/) [Cloudflare 浏览器预验证](https://developers.cloudflare.com/cloudflare-challenges/concepts/clearance/)

Agent 注册和 WSS 握手发送 `NetworkTrafficMonitor/<版本> (Agent)`，供网关日志识别。收到质询时，安装器和 Agent 日志会显示 Cloudflare 质询及可用的 CF-Ray。Agent 通信应走管理员批准的机器入口。可在 Panel 环境中设置 `PANEL_AGENT_URL=https://agent-monitor.example.com`，使用私网或 VPN 可达的 HTTPS 反代，并在反代上转发注册、身份验证和 WSS 路由。新生成的远程安装命令会使用该地址，浏览器仍使用原来的 Panel 地址。同机 Agent 继续使用回环地址。已安装的 Agent 可以运行 `sudo monitorctl --role agent configure --panel https://agent-monitor.example.com` 切换到新入口。

Cloudflare 免费 Bot Fight Mode 对该站点的 API 客户端也可能发出质询。由持有该站点权限的管理员选择兼容机器流量的产品配置或独立入口。普通 User-Agent 可用于定位请求来源。 [Cloudflare Bot Fight Mode 限制](https://developers.cloudflare.com/bots/get-started/bot-fight-mode/) [Cloudflare Super Bot Fight Mode](https://developers.cloudflare.com/bots/get-started/super-bot-fight-mode/)
