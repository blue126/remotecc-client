# remotecc 客户端

[English](README.md) | 简体中文

remotecc 把你的电脑接入 RemoteCC 工作区：用管理员发给你的设备包装好一次，之后开机自动连上你自己的 VM。

这份说明写给员工的 AI 助手（Claude Code、Codex 等）。助手照着做，员工本人只需要在提示时输入电脑的管理员密码。

目前只支持 macOS（Apple 芯片和 Intel 都可以）。remotecc 各条命令的输出是英文，直接运行 `remotecc` 打开的状态界面是中文。

## 开始之前

- 员工已从“我的工作区”（https://remotecc.net/me）下载了设备包（页面第 1 步，那里叫“接入包”）：一个文件 `remotecc-device-bundle.zip`，通常在 `~/Downloads`。不用解压；Safari 已自动解压成 `remotecc-device-bundle` 文件夹也可以。
- 员工的账号是这台 Mac 的管理员（能用 `sudo`）。
- 不要让员工把设备包、私钥、验证码或授权链接发给任何人，也不要把它们贴进聊天。

## 1. 安装或更新

```sh
curl -fsSL https://github.com/blue126/remotecc-client/releases/latest/download/install.sh | sh -s -- --json
```

首次安装和以后更新都用这一条。员工自己运行时用“我的工作区”第 2 步里的写法：结尾是 `| sh`，不带 `-s -- --json`，做的事一样，结果写成给人看的文字。它从 [GitHub Releases](https://github.com/blue126/remotecc-client/releases/latest) 下载与芯片对应的程序，核对 SHA-256，连同签名的发布清单放进 `/usr/local/bin`，再运行 `sudo remotecc install`；install 在改动电脑之前先用这份清单核对程序。不要在前面加 `sudo`：需要时它会提示输入电脑的管理员密码。下载失败或核对不对时，它会在改动电脑之前停下，你也停下。更新会重启 remotecc 的后台服务，隧道短暂断开。

它在 `~/Downloads` 里找设备包：`remotecc-device-bundle.zip`、Safari 解压出的 `remotecc-device-bundle` 文件夹，或旁边带 `device-bundle.sha256` 的 `device-bundle.zip`。更新时也要能找到它。设备包在别处时，把路径（或解压后的文件夹）放在 `--json` 后面。

安装会注册系统服务、建立隧道、等第一次握手，最多两分钟，再检查连接，最多再等三分钟。期间按 Ctrl-C 不会打断它。

结果是 `INSTALLED` 就装好了。安装会在 `~/.ssh/config` 顶部加一段由 remotecc 管理的配置，原有内容不变。

## 2. 检查与使用

```sh
remotecc verify --json   # 检查守护进程、隧道、握手、证书指纹和 ssh；通过时是 CONNECTION_VERIFIED
remotecc status --json   # 隧道状态、最近一次握手、远程桌面地址
remotecc                 # 状态界面（连接、断开、按 s 打开或关闭加速、按 o 在浏览器里打开工作区桌面；“自动检查更新”不会安装新版本，更新要重新运行第 1 步的命令）；按回车进入工作区（需要在员工自己的终端窗口里运行）
```

进入工作区用的是 mosh，换网络或电脑睡眠后会话不断。安装不会替你装它：`brew install mosh`。没有 mosh 时，`remotecc` 会提示，并可改用 ssh：直接按回车用 ssh 进入，输入 `q` 再按回车退出。

也可以 `mosh <员工ID>-vm` 或 `ssh <员工ID>-vm` 登录。

个人 Claude 只在 VM 里登录：在 VM 里运行 `workspace-login`，它会在 VM 的 Firefox 里打开授权页面，并显示 VM 远程桌面的地址。状态界面的“打开工作区桌面”（按 o）核对证书后打开同一个桌面，桌面没有运行时会先启动它；只按 o 不会开始登录。不要在员工自己的电脑上登录个人 Claude，也不要用本机浏览器打开 Claude 的授权链接。

## 给助手：读结果

- 加 `--json` 时，标准输出恰好一行 JSON，`code` 是结果码，其余是不含机密的字段；格式见 [cli-output.schema.json](docs/contracts/cli-output.schema.json)。不加时输出写给人看，不要解析。
- 退出码 0 表示成功；其他退出码按类别区分，全部结果码、含义、下一步和退出码见 [result-codes.md](docs/contracts/result-codes.md)。
- 需要原因细节时加 `--verbose`；安装的完整记录在 `/Library/Application Support/remotecc/logs/install.log`（root 可读）。

常见结果码：

| 结果码 | 怎么办 |
| --- | --- |
| `NEEDS_ADMIN` | 用 `sudo` 重新运行同一条命令。 |
| `BUNDLE_NOT_FOUND` | 让员工从“我的工作区”下载设备包，或把路径放在 install 后面。 |
| `BUNDLE_AMBIGUOUS` | `~/Downloads` 里有多个设备包：选输出列出的其中一个，把路径放在 install 后面。 |
| `BUNDLE_SIGNATURE_INVALID` | 设备包损坏或被改动：不要用它，重新下载；仍然失败就联系管理员。 |
| `BINARY_SIGNATURE_INVALID` | 程序与签名的发布清单不符，或旁边缺清单或签名；电脑没有改动。重新运行第 1 步的命令，它会把这几个文件都重新下载。不要删安装目录（`/Library/Application Support/remotecc`）里的文件。仍然失败就把输出交给管理员。 |
| `INSTALL_ROLLED_BACK` | 两分钟内没连上 Hub，安装已撤销，连接和安装前一样：检查网络后重装，仍然失败把输出交给管理员。 |
| `INSTALLED_VERIFY_FAILED` | 已装好但检查没过：看输出里 `verify` 的结果码处理，然后重装。 |
| `SSH_CONFIG_UNSAFE` | `~/.ssh/config` 是链接或特殊文件，remotecc 没动它：换成普通文件后重装。 |
| `NO_RECENT_HANDSHAKE` | 隧道在但 Hub 没回应：检查能否上网，换个网络重试，持续出现联系管理员。 |
| `TLS_PIN_FAILED` | 远程桌面证书不对，连接可能被劫持：不要打开该地址，联系管理员。 |

## 手动下载并放好程序

不想直接运行网上的脚本时用这一段，代替上面那一条；之后运行 `sudo remotecc install --json`。整段作为一条命令运行，不要拆开：后面几行要用前面设的变量和所在目录。

```sh
(
  set -e
  arch=$(uname -m); [ "$arch" = x86_64 ] && arch=amd64
  cd "$(mktemp -d)"
  curl -fsSLO "https://github.com/blue126/remotecc-client/releases/latest/download/remotecc_darwin_${arch}"
  curl -fsSLO "https://github.com/blue126/remotecc-client/releases/latest/download/remotecc-release.json"
  curl -fsSLO "https://github.com/blue126/remotecc-client/releases/latest/download/remotecc-release.json.minisig"
  curl -fsSLO "https://github.com/blue126/remotecc-client/releases/latest/download/SHA256SUMS"
  grep " remotecc_darwin_${arch}\$" SHA256SUMS | shasum -a 256 -c -
  sudo mkdir -p /usr/local/bin
  sudo install -m 0644 remotecc-release.json remotecc-release.json.minisig /usr/local/bin/
  sudo install -m 0755 "remotecc_darwin_${arch}" /usr/local/bin/remotecc
)
```

核对那一行必须输出 `OK`；不是 `OK` 时整段会在放置程序之前停下，你也停下，不要继续。三个文件要放在同一个目录：程序旁边没有发布清单和签名时，安装会拒绝（`BINARY_SIGNATURE_INVALID`）。

## 注意

- 不要在“系统设置 → 通用 → 登录项与扩展”的后台项目里关掉 remotecc，关掉后隧道不再自动启动。
- 换了电脑，就在新电脑上用同一个设备包再装一次。同一时间只能有一台电脑在线。
- 不支持退回旧版本：0.4.2 之后的旧版程序运行时会转交给已安装的版本，`sudo remotecc install` 也一样。0.4.2 及更早的程序不会转交，可能把旧版本装回去，不要用它安装。新版本有问题就告诉管理员，等修复版。
- `remotecc status` 显示 `UPDATE_ROLLED_BACK` 时，说明自动更新失败，已换回上一版本。这时换新设备包用 `sudo remotecc install --json`，不要用第 1 步的命令，它会装上刚失败的版本。
- 设备包丢了，让员工登录“我的工作区”重新下载；那里没有可下载的设备包时，再找管理员。
