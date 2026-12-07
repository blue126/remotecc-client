# remotecc 客户端实施计划

2026-11-16。本页是摘要，权威来源（规划文档在私有 remotecc 仓库的 `_bmad-output/initiative-remotecc-client/`，公开镜像里没有，链接只在私有仓库里有效）：

- 需求：[`prd-remotecc-client-2026-11-15.md`](../../_bmad-output/initiative-remotecc-client/prd-remotecc-client-2026-11-15/prd-remotecc-client-2026-11-15.md)（35 条 FR）
- 架构：[`architecture-remotecc-client-2026-11-15.md`](../../_bmad-output/initiative-remotecc-client/architecture-remotecc-client-2026-11-15/architecture-remotecc-client-2026-11-15.md)（AD-1 至 AD-18）
- 拆分：[`initiative-remotecc-client.md`](../../_bmad-output/initiative-remotecc-client/initiative-remotecc-client.md) 与 [`tickets/`](../../_bmad-output/initiative-remotecc-client/tickets/tickets.toml)（6 个 epic、50 个 story）
- 进度：`tickets.py status _bmad-output/initiative-remotecc-client`

## 形态

一个 Go 二进制 `remotecc`：

- 以 root/SYSTEM 常驻的守护进程，内嵌 wireguard-go，管网卡和唯一一条 `<GATEWAY>/32` 路由；
- 一次性的 `sudo remotecc install`；
- 员工日常用的 TUI/CLI，经本机控制通道与守护进程通信。

签名用两把密钥：设备包密钥在私有执行器上签设备包，发布密钥由负责人离线签发布清单。GitHub 中不放任何签名密钥。

分发：2026-12-07 负责人决定经 GitHub Releases（`blue126/remotecc-client`）发布，资产为 `make cross` 的 `remotecc_darwin_<arch>` 与 `SHA256SUMS`；员工的助手按 [README](../README.md) 下载、校验、放到 `/usr/local/bin` 后安装。

## 模块

六边形结构（AD-1）：核心只依赖接口，平台差异全部在适配器里。

| 层 | 目录 | 内容 |
| --- | --- | --- |
| 入口 | `cmd/remotecc` | 子命令分发 |
| 角色 | `internal/app/{daemon,install,tui,cli}` | 四种运行角色 |
| 核心 | `internal/core/bundle` | 设备包解析与 schema v3 校验（只收内存字节） |
| | `internal/core/trust` | minisign 验签，两个写死的公钥集合 |
| | `internal/core/tunnel` | wireguard-go 设备、线路、自检 |
| | `internal/core/update` | 检查、下载、验签、试运行监督、指针切换 |
| | `internal/core/control` | 换行 JSON 控制协议与白名单 |
| | `internal/core/verify` | TLS 指纹、ssh 主机密钥检查 |
| | `internal/core/{codes,state,paths}` | 结果码注册表、安装目录状态、路径表 |
| 端口 | `internal/port` | 16 个接口，每个在 `port/fake` 有假实现 |
| 适配器 | `internal/platform/{darwin,linux,windows}` | 端口的平台实现 |

## 平台差异

| 方面 | macOS | Linux | Windows |
| --- | --- | --- | --- |
| 服务 | LaunchDaemon（KeepAlive） | systemd 系统单元（`Restart=always`） | Windows 服务（失败恢复、DACL） |
| 网卡 | utun | tun | wintun（DLL 内嵌，安装时释放） |
| 地址与路由 | 点对点地址，系统工具绝对路径调用 | 点对点地址，系统工具或 netlink | winipcfg |
| 控制通道 | Unix socket | Unix socket | 命名管道（SDDL） |
| 对端身份 | getpeereid | SO_PEERCRED | 管道客户端 SID |
| 降权写员工文件 | setuid 子进程 | setuid 子进程 | 会话令牌 + `CreateProcessAsUser` |
| 安装目录 | `/Library/Application Support/remotecc` | `/opt/remotecc` | `%ProgramFiles%\remotecc` + `%ProgramData%\remotecc` |
| 旧隧道 | wg-quick utun | wg-quick 接口 | `WireGuardTunnel$<tunnel>` 服务 |
| 进入工作区 | mosh（无则 ssh） | mosh（无则 ssh） | WSL 内 mosh，否则 OpenSSH |
| 更新切换 | `current` 符号链接 rename | 同 macOS | 改服务 ImagePath |

## 里程碑

| 里程碑 | 对应 epic | 完成标志 |
| --- | --- | --- |
| M0 骨架 | Story 1.1 | module、目录、MIT、6 个目标交叉编译、架构测试与端口完整性测试通过 |
| M1 Mac 可接入 | Epic 1 | Mac 上一次 `sudo remotecc install` 后开机即连，`verify` 通过；设备包契约交给私有侧并通过兼容性验收 |
| M2 Mac 日常可用 | Epic 2、3 | TUI、换线路、唤醒恢复、日志；从旧隧道迁移与卸载 |
| M3 Mac 试点 | Epic 4 | 自更新、两段式发布、tap、安装脚本、README、运维手册；门禁启用并通过伪造发布演练；走通一次真实更新后开始 Mac 试点 |
| M4 Linux 试点 | Epic 5 | Linux 适配器、安装、迁移；root CI 测试；Linux 试点 |
| M5 Windows 试点 | Epic 6 | spike 先行（可在 M0 后并行）；Windows 全套；Windows 试点 |
| M6 下线 bootstrap | — | 三平台全员迁移并稳定两周 |

## 需要负责人逐项授权的事

GitHub 建仓库与推送、homebrew-tap 仓库、仓库保护与 2FA 等门禁、SignPath 申请、生成发布密钥。私有侧 wsctl 的 v3 改造在私有仓库进行，不在本仓库范围内。
