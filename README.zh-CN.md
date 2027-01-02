# remotecc 客户端

[English](README.md) | 简体中文

remotecc 把员工的 Mac 接入 RemoteCC 工作区，也就是员工自己的一台虚拟机（VM）。只需安装一次，以后开机会自动连接。

这份说明写给员工的 AI 助手（Claude Code、Codex 等），文中的“你”是助手。**单独成块的命令由员工运行**，在员工自己的终端窗口里（例如“终端”应用）。正文里的命令由你运行（另有说明的除外），都不需要 `sudo`。

## 规则

- **只支持 Mac。** 员工的电脑是 Windows（包括 WSL）或 Linux 时，说明 remotecc 还不支持，然后停下。
- **不要运行 `sudo`，不要索要或转交密码。** 电脑密码由员工在自己的终端里输入。
- **机密不进聊天：** 设备包、私钥、验证码、授权链接。remotecc 的输出里没有这些，可以贴出来。
- **要改 Mac 上的其他东西，先问员工，** 例如 `~/.ssh/config`，并留一份备份。需要 `sudo` 的，写好命令请员工运行。

## 开始之前

- 员工的账号必须是这台 Mac 的管理员。不是的话就停下，告诉 RemoteCC 管理员（下文的“管理员”都指这个人）。
- 员工从[我的工作区](https://remotecc.net/me)下载设备包，那里叫“接入包”。它是一个文件 `remotecc-device-bundle.zip`，留在“下载”文件夹里就行；那里如有旧的设备包，请员工先删掉。不用解压；Safari 已经解压成文件夹也可以。

## 四步接入

### 1. 请员工运行安装命令

```sh
curl -fsSL https://github.com/blue126/remotecc-client/releases/latest/download/install.sh | sh
```

前面不要加 `sudo`，需要密码时它会提示。它下载 remotecc，核对后安装。下载完后可能还要五分钟左右，等它自己结束。然后请员工把全部输出贴给你。输出是英文。

### 2. 读结果码

结果码在最后一行的括号里，例如 `(result code INSTALLED)`。

- `INSTALLED`：继续第 3 步。
- `INSTALLED_VERIFY_FAILED`：已经装好，但连接检查没有通过。要处理的是 `Connection check` 那一行里的结果码。它下面的 `What to do` 那一行写着怎么办。那里给出了可以尝试的办法，就先照做，再请员工重新运行安装。如果那里只是警告并要求联系管理员，或重装后仍然失败，就把输出交给管理员，然后停下。
- `BUNDLE_NOT_FOUND`、`BUNDLE_AMBIGUOUS`，或完全没有结果码；以及 `INSTALL_PATH_UNSAFE`、`STATE_PATH_UNSAFE`、`TUNNEL_CONFLICT` 的输出没有指明目录或隧道时：见[安装没有完成时](#安装没有完成时)。
- 其他结果码：按 `Next step` 那一行做。不清楚时查[结果码表](docs/contracts/result-codes.md)，不要猜。表和这份说明不一致时，以这份说明为准。

“重新运行安装”（run the install again）指再运行一次上次用的安装命令：第 1 步的命令、带设备包路径的那条，或你下载的脚本。更新失败之后，先看[更新](#更新)一节。“换一条线路”（another route）由员工在状态界面里选，用 `remotecc` 打开，前提是设备有多条线路。

### 3. 你来检查连接

运行 `remotecc verify --json`。它输出一行 JSON，`code` 应当是 `CONNECTION_VERIFIED`。如果是别的结果码，按[结果码表](docs/contracts/result-codes.md)里的下一步做，再检查一次，通过后才继续。仍然不通过，就把输出交给管理员，然后停下。

### 4. 请员工运行 remotecc

```sh
remotecc
```

这一条你运行不了，它需要有人操作的终端窗口。它会打开中文的状态界面，按回车进入 VM。

员工自己的 Claude 账号只在 VM 里登录，不在 Mac 上登录。员工进入 VM 后先运行 `workspace-login`，在这之前不要运行 `claude`。`workspace-login` 会在 VM 里打开 Firefox，并显示 VM 远程桌面的地址。员工在 Mac 的浏览器里打开这个地址，就能看到 VM 里的 Firefox，在那里登录 Claude。Claude 的授权链接本身不要用 Mac 上的浏览器打开。详细步骤见[快速开始](https://remotecc.net/docs/quick-start/)的第 4 步。

## 安装没有完成时

只要有结果码，程序就已经在 Mac 上，下面的命令都能运行。运行后同样按第 2 步读结果。

### 没有结果码

安装在 remotecc 运行之前就停下了，原因通常写在 `error:` 开头的那一行。

- 下载失败，或只有 `curl:` 开头的一行：检查 Mac 能否上网，再请员工运行一次第 1 步。仍然失败就把输出交给管理员。
- `the download does not match its SHA-256`（下载的文件校验不一致）：停下。不要重试，也不要换别的办法安装，告诉管理员。
- 其他情况：按输出里说的做；不清楚时，把输出交给管理员。

### 找不到设备包，或有好几个

结果码是 `BUNDLE_NOT_FOUND` 时，问员工文件在哪里，或请员工下载。如果文件其实就在“下载”里，按[下一节](#输出没有指明目录或隧道)加 `--verbose` 运行，看为什么没找到。结果码是 `BUNDLE_AMBIGUOUS` 时，输出列出了在“下载”里找到的文件，和员工确认用哪一个，通常是最后下载的。然后把下面命令里的路径换成那个文件（或解压出的文件夹）的完整路径，交给员工运行。保留引号；引号里用 `$HOME`，不要用 `~`，`~` 在引号里不起作用：

```sh
sudo remotecc install "$HOME/Downloads/remotecc-device-bundle (1).zip"
```

不要把路径接在第 1 步的命令后面。

### 输出没有指明目录或隧道

不要凭猜测改权限。请员工用下面的命令再安装一次，它会输出详细信息。之前指定过设备包路径的，把带引号的路径加在最后：

```sh
sudo remotecc install --verbose
```

详细信息在 `Detail` 那一行下面。看了仍不清楚，就把输出交给管理员。

## 先看脚本再运行

你或员工不想直接运行网上的脚本时，用这个办法代替第 1 步的命令，不要自己拼一套安装步骤。你用 `curl -fsSL -o "$HOME/remotecc-install.sh" https://github.com/blue126/remotecc-client/releases/latest/download/install.sh` 下载脚本，读一遍，告诉员工它做什么。再请员工运行：

```sh
sh "$HOME/remotecc-install.sh"
```

## mosh（可选）

装了 mosh，换网络或电脑睡眠后，VM 里的会话不会断。没装时 `remotecc` 会提示，再按一次回车就用 ssh 进入。

安装任何东西之前先问员工。员工同意后，运行 `brew install mosh`。没有 Homebrew 时，由员工先按 https://brew.sh 的说明在自己的终端里装好。

## 更新

下面两条命令的超时时间都设为至少 6 分钟。

1. **查有没有新版本。** 运行 `remotecc check-update --json`。它可能会下载新版本，但不会安装。`code` 是 `OK` 时，`pending_update` 是可以安装的版本；是 `null` 就说明没有新版本。
   - `INVALID_ARGUMENT`：现在的版本太旧，还没有这个命令。告诉员工连接会短暂断开，同意后请员工运行第 1 步，只运行一次。结果按第 2 步处理，得到 `INSTALLED` 后再查。如果仍是 `INVALID_ARGUMENT`，说明已经是最新的公开版本：告诉员工，然后停下。
   - `UPDATE_BUSY`：过几分钟再运行一次。两次都不行，就告诉管理员。
   - 其他结果码：按[结果码表](docs/contracts/result-codes.md)里的下一步做。
2. **先征得同意。** 告诉员工新版本号，以及连接会断开，通常几秒，最长约 4 分钟。员工同意后才运行 `remotecc apply-update --json`。
   - `OK`：新版本即将启动，还不知道是否成功。等三分钟，再做第 3 项。
   - `UPDATE_BUSY`，并且 `update` 是 `null`：当时没有等待安装的版本，回到第 1 项。
   - 其他情况的 `UPDATE_BUSY`，或命令在你这边超时：更新可能还在进行，不要重跑这条命令。等 5 分钟，再做第 3 项。
   - `UPDATE_TRIAL_FAILED`：更新失败，见下文。
   - 其他结果码：按结果码表里的下一步做。
3. **核对结果。** 运行 `remotecc status --json`。
   - `daemon_version` 是新版本，并且 `update_problem` 是 `null`：更新成功。
   - `update_problem` 是 `UPDATE_ROLLED_BACK`：更新失败，见下文。
   - `daemon_version` 仍是旧版本，也没有报告问题：按第 1 项再查一次。如果查到的还是同一个新版本，说明它没有装上，征得同意后再做一次第 2 项，不做第三次，仍然如此就告诉管理员。如果 `pending_update` 是 `null`，就是更新失败。
   - `code` 是 `DAEMON_NOT_RUNNING`：再等一分钟，重新查看。仍然如此就告诉管理员。

**更新失败时，** 员工用的仍是原来的版本。告诉员工，也告诉管理员；有结果码的，一并交给管理员。不要让员工重新运行第 1 步，它会装上刚失败的版本。修复版发布之前如果必须安装，例如换新的设备包，用[带设备包路径](#找不到设备包或有好几个)的那条命令。修复版发布后，`remotecc check-update --json` 会查到它。如果它查到的还是同一个版本，失败的原因可能是网络：过一会儿征得员工同意，再做一次第 2 项。第二次失败后，不会再提示这个版本。

## 其他提醒

- 不要在“系统设置 → 通用 → 登录项与扩展”里关掉 remotecc，关掉后它不再自动连接。
- 换了 Mac，就在新电脑上用同一个设备包再走一遍这四步。同一时间只能有一台电脑连接。
- 设备包丢了，请员工从“我的工作区”重新下载。那里没有时，找管理员。
- 不支持退回旧版本，所以不要用旧版本的 remotecc 安装。新版本有问题就告诉管理员，等修复版。
