# macOS 手工验收清单

需要真机、root 或重启的验收项。只在隔离的测试 Mac 上做，使用开发构建（`0.0.0-dev`）、测试 Hub 与测试设备包，不用真实设备包或生产密钥。例外是写明用发布版的项：`make build VERSION=…` 的程序没有签名，装不上（`BINARY_SIGNATURE_INVALID`），所以要用正式 Release，或按管理员手册 6.1 由负责人签过的草稿；发布版只认正式密钥签的设备包，用测试员工的。装过发布版的 Mac 怎样再装开发构建，见“发布签名核对与防降级（4.6）”一节。每项记下日期、macOS 版本、构建的提交与结果，命令输出原样保留作为证据。

下文的路径都来自 `internal/core/paths`：

| 名称 | 位置 |
| --- | --- |
| 安装目录（程序根与数据根） | `/Library/Application Support/remotecc/` |
| 服务运行的程序 | `/Library/Application Support/remotecc/current/remotecc daemon` |
| 服务标签 | `com.github.blue126.remotecc` |
| plist | `/Library/LaunchDaemons/com.github.blue126.remotecc.plist` |
| 控制端点 | `/Library/Application Support/remotecc/run/remotecc.sock` |
| 守护进程日志 | `/Library/Application Support/remotecc/logs/daemon.log` |
| launchd 接住的标准输出与错误 | `logs/com.github.blue126.remotecc.out.log`、`.err.log` |

以下 shell 片段假定：

```sh
ROOT="/Library/Application Support/remotecc"
SOCK="$ROOT/run/remotecc.sock"
LABEL=com.github.blue126.remotecc
```

## 一、root 测试

普通用户在仓库根目录编译测试程序，再以 root 运行；`env -i` 保证测试不依赖调用者的环境。

```sh
go test -c -o darwin.test ./internal/platform/darwin
```

| 测试 | 命令 | 核对 |
| --- | --- | --- |
| 服务注册与拉起（1.9 下 B） | `sudo env -i REMOTECC_ROOT_TESTS=1 ./darwin.test -test.run RootService -test.v` | 以测试标签 `com.github.blue126.remotecc.roottest` 和忽略参数、常驻的替身脚本安装；plist 经 `plutil -lint`，`KeepAlive`、`RunAtLoad` 为真，`ProgramArguments` 为替身与 `daemon`；启动后 `kill -9`，10 s 内出现新 pid；卸载后不留 plist |
| utun 与路由（1.9 上 A） | `sudo env -i REMOTECC_ROOT_TESTS=1 ./darwin.test -test.run 'RootConfigure|RootMTUChange|RootExplicitRoute|RootKilledHolder' -test.v` | 只新增网关主机路由，默认路由、DNS、其他接口不变；持有者被杀后接口与路由消失 |
| 控制端点权限（1.9 中 A1/A2） | `sudo env -i REMOTECC_ROOT_TESTS=1 REMOTECC_TEST_EMPLOYEE_UID=<员工 uid> REMOTECC_TEST_OTHER_UID=<另一账号 uid> ./darwin.test -test.run RootControl -test.v` | 员工与 root 可连，另一账号在 `connect` 得 `EACCES`；服务端认出员工 uid 与 root 的 `"0"` |
| UserFS 降权子进程（1.10） | `sudo env -i REMOTECC_ROOT_TESTS=1 REMOTECC_TEST_EMPLOYEE_UID=<员工 uid> ./darwin.test -test.run RootUserFS -test.v` | 子进程（测试程序的副本，内部角色 `__userfs`）以员工 uid/gid 运行：员工目录下建目录、写文件成功且属主为员工；写入、替换、读取、删除 root 目录与 root 文件都得权限错误，文件不变；指向 root 目录和指向员工自己目录的符号链接都被拒（`ErrSymlink`），目标不变 |
| 安装目录自检（1.10） | `sudo env -i REMOTECC_ROOT_TESTS=1 ./darwin.test -test.run RootInstallCheck -test.v` | 在 `/Library/Application Support/rcct-<随机>/remotecc` 建的安装目录按真实属主与模式通过自检（本机 `/`、`/Library`、`/Library/Application Support` 作为祖先一并检查）；祖先组可写或不属 root、`wg.key` 0644、`state.json` 属 nobody、`logs/` 0755、`current` 指向 `versions/` 之外或不是链接、安装目录换成符号链接，各自得 `INSTALL_PATH_UNSAFE` 对应的错误并指出该路径，撤销后再次通过 |

每个测试都须见到 `--- PASS`，不能是 `--- SKIP`。`RootService` 在 plist 已存在时直接失败，不覆盖；那时先确认没有残留的测试任务（`sudo launchctl list com.github.blue126.remotecc.roottest`），再删掉该 plist。

`RootService` 在第一次 kill 之前先等过 launchd 的 `ThrottleInterval`（10 s）：launchd 距上次启动不足 10 s 时会推迟拉起，长期运行的守护进程不受此影响。

## 一（补）、install 的校验与准备（1.12）

在测试 Mac 上，以员工账号登录，用 `make build DEV_BUNDLE_KEYS=<测试密钥>` 的开发构建与 `docs/contracts/testdata/bundle-v3/ok-base` 的设备包。1.12 的 install 到准备阶段为止：返回 `OK`、`"stage":"prepared"`，不写员工文件、不启动守护进程。1.13 起 install 在准备之后继续（见下一节）：下表中“返回 `OK`、`"stage":"prepared"`”“守护进程未启动”“员工主目录下没有新文件”三处核对改按下一节的结果判断，其余准备阶段的核对照做。

**输出的两种形式。** remotecc 的命令行输出全部是英文。stdout 是终端时，它只输出给人看的文字：结论（标签与说明）、需要的字段、提醒、下一步（`Next step:`），末尾括号里是结果码（`(result code …)`）；技术细节只在加 `--verbose` 时显示，install 另记在 `logs/install.log`，末行指出路径。stdout 不是终端（重定向、管道、助手调用）或加了 `--json` 时，stdout 是一行 JSON，stderr 是提醒、技术细节与结果码说明。下文“JSON 的……”的核对，在终端里加 `--json` 运行，或把 stdout 重定向到文件；“终端里……”的核对不加 `--json`。

**校验阶段零改动。** 每项前后各取一次快照并比较，须完全相同：

```sh
snap() {
  sudo ls -laR "/Library/Application Support/remotecc" 2>&1
  sudo stat -f '%m %z' "/Library/Application Support/remotecc/antirollback.json" 2>&1
  ls -la /Library/LaunchDaemons; ifconfig; netstat -rn -f inet
  ls -laR ~/.remotecc ~/EmployeeWorkspace 2>&1; ls -la ~/Downloads
}
snap > /tmp/before; <运行该项的命令>; snap > /tmp/after; diff /tmp/before /tmp/after
```

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 未提权 | `bin/remotecc install --allow-dev-build "<带空格的路径>/device-bundle.zip"` | `NEEDS_ADMIN`；JSON 的 `command` 与终端里的 `Run:` 一行给出 `sudo remotecc install --allow-dev-build '<路径>'`，参数原样保留、路径引号正确（命令按已装好的 `remotecc` 写；测试机上 `remotecc` 不在 PATH 时，把开头换成 `bin/remotecc` 再运行） |
| 登记员工不明 | `sudo env -u SUDO_UID -u SUDO_USER "$PWD/bin/remotecc" install --allow-dev-build`（`sudo -i` 不行：它会把 `SUDO_UID` 带进 shell） | `REGISTERED_USER_UNKNOWN`；加 `--user <员工>` 后通过此项 |
| 开发构建未许可 | `sudo bin/remotecc install` | `DEV_BUILD_REFUSED` |
| 找不到 / 不唯一 | `~/Downloads` 中无包；再放 `device-bundle.zip` 与 `device-bundle (1).zip` | `BUNDLE_NOT_FOUND`；`BUNDLE_AMBIGUOUS`，JSON 的 `candidates` 与终端里 `Device bundles found:` 下列出两个文件名 |
| 包被拒 | 用 `signature-manifest-changed` 向量 | `BUNDLE_SIGNATURE_INVALID` |
| 被取代 | 先完成一次准备，再用 `issued_at` 更早的同一 `device_id` 的包（要有同一设备、签发时间不同、客户端信任的两个包） | `BUNDLE_SUPERSEDED` |
| 安装目录不安全 | `sudo chmod g+w "/Library/Application Support/remotecc"` 后运行，之后改回 | `INSTALL_PATH_UNSAFE`，指出该目录 |
| 状态目录不安全 | `ln -s /tmp ~/.remotecc` 后运行，之后删掉链接；再对 `~/EmployeeWorkspace`（状态目录原来的位置在它下面）同样做一次 | 两次都是 `STATE_PATH_UNSAFE`，指出该链接 |

**准备阶段。** 干净系统上 `sudo bin/remotecc install --allow-dev-build`：

| 核对 | 方法 |
| --- | --- |
| 返回 `OK`、`"stage":"prepared"`、`"dev_build":true`，输出有 `Warning: this is a development build, not for the pilot.`（终端里在结论之后，`--json` 时在 stderr） | 输出 |
| `versions/0.0.0-dev/remotecc` 0755、属主 root（属组继承 `/Library/Application Support`，通常是 `admin`；组不可写即可），内容与 `bin/remotecc` 相同；`current` 是指向 `versions/0.0.0-dev` 的符号链接 | `sudo ls -la`、`sudo cmp` |
| `wg.key`、`device.json`、`state.json`、`antirollback.json` 均 0600 root；`device.json` 不含 `wg.key` 内容；`state.json` 的员工状态目录为 `~/.remotecc/<device_id>` | `sudo ls -la`、`sudo grep -cFf wg.key device.json` 为 0（私钥不上命令行） |
| plist 存在，`ProgramArguments` 为 `/Library/Application Support/remotecc/current/remotecc` 与 `daemon`，不含 `bin/` 的路径；守护进程未启动 | `plutil -p`、`sudo launchctl list com.github.blue126.remotecc` 报找不到 |
| 员工主目录下没有新文件；`~/.ssh/config` 未变 | `ls -laR ~/.remotecc ~/EmployeeWorkspace`、`shasum ~/.ssh/config` 前后比较 |
| 读入后替换包不影响结果 | 另开终端在 install 运行时把 `~/Downloads/device-bundle.zip` 换成任意内容，结果与写入的 `device.json` 不变（时机难控，尽力而为） |
| 中断后重跑 | 准备完成后 `sudo rm device.json state.json`，同一包重跑：返回 `INSTALLED`（或 `INSTALLED_VERIFY_FAILED`），`wg.key` 未变（`stat -f %m`），`device.json` 的 `client_public_key` 与 `wg.key` 配套 |
| Ctrl-C 不打断 install | 首次安装等隧道时按 Ctrl-C 与 Ctrl-\：install 继续，照常给出结果；结束后 `sudo launchctl list com.github.blue126.remotecc` 与结果一致（成功则存在，`INSTALL_ROLLED_BACK` 则不存在） |
| sudo 下的 PATH | `sudo env PATH=/tmp/evil:$PATH bin/remotecc install …`，`/tmp/evil/launchctl` 为会留下标记文件的脚本：标记文件不出现 |
| 重装另一版本时先停后启（本表最后做） | 开发构建的守护进程运行时，用测试员工的设备包装一次发布版 `X.Y.Z`（正式 Release 或签过的草稿）：`sudo log show --predicate 'process == "launchd"' --last 5m` 中先 unload 后 load；`versions/` 只剩 `0.0.0-dev` 与 `X.Y.Z`。做完按“再装开发构建”（4.6 一节）恢复：先卸载，再删 `antirollback.json`，否则后面各节的开发构建都得 `INSTALL_DOWNGRADE_REJECTED` |

## 一（续）、install 的员工文件、启动与结果（1.13）

同上一节的测试 Mac、开发构建与 `ok-base` 设备包（测试 Hub 须能让隧道起来、verify 通过）。每项保留 install 的 stdout、stderr 与 `sudo cat "$ROOT/logs/install.log"`；JSON 的核对加 `--json`，终端输出的核对不加（见上一节“输出的两种形式”）。

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 全新安装成功 | 干净系统上 `sudo bin/remotecc install --allow-dev-build` | `INSTALLED`；JSON 含 `registered_user`（员工账号）、`device_id`、`vm_hostname`、`desktop_url`、`version`、`"verify":"CONNECTION_VERIFIED"`；终端里（不加 `--json`）依次是 `✓ Installed: remotecc is installed and the connection is verified.`、`Employee:`、`Workspace:`、`Remote desktop:`、Login Items & Extensions 提醒、`Next step: Run remotecc to enter the workspace.` 和 `(result code INSTALLED)`，没有 JSON、技术细节，也不重复同一句话；`sudo launchctl list com.github.blue126.remotecc` 有 pid |
| 员工文件 | `ls -la ~/.remotecc ~/.remotecc/<device_id>` | 两个目录都是 `drwx------`，`client-key`、`known_hosts`、`ssh_config` 均 `-rw-------`，属主都是员工（不是 root）；`ssh_config` 与 `client/internal/core/sshconfig/testdata/ssh_config.golden` 只差 `Host` 行与路径 |
| verify 以员工身份运行 | install 运行时另开终端 `ps -o user,command -ax \| grep '[r]emotecc verify'`（时机难控，尽力而为） | 用户列为员工账号 |
| `~/.ssh/config` 普通文件 | 先 `printf 'Host x\n  User y\n' > ~/.ssh/config; chmod 644 ~/.ssh/config`，再装 | 首三行为 `# BEGIN remotecc (managed, do not edit)`、`Include "<状态目录>/ssh_config"`、`# END remotecc`，其后逐字节是原内容（`tail -n +4 ~/.ssh/config \| cmp - <原文件副本>`）；`stat -f %Lp ~/.ssh/config` 仍为 644；`ssh -G oci-hub-<员工ID>` 显示 `hostname <网关>` |
| 重复安装不重复添加 | 再运行一次 install | `grep -c 'BEGIN remotecc' ~/.ssh/config` 为 1 |
| `~/.ssh/config` 不安全 | 分别做：换成符号链接；`ln ~/.ssh/config ~/.ssh/config.hard`；`rm ~/.ssh/config; mkfifo ~/.ssh/config`；各装一次，之后恢复 | `SSH_CONFIG_UNSAFE`；`ls -laT ~/.ssh` 前后完全相同（含修改时间）；守护进程照常运行、隧道 up |
| `~/.ssh/config` 写入失败 | `sudo chflags uchg ~/.ssh` 后装（禁止在目录中改名），之后 `sudo chflags nouchg ~/.ssh` | `SSH_CONFIG_WRITE_FAILED`；`shasum ~/.ssh/config` 前后相同；守护进程照常运行 |
| 隧道起不来时回滚 | 干净系统上让测试 Hub 不可达（例如断开 Hub 的 WireGuard 端口）后装 | 约 120 s 后 `INSTALL_ROLLED_BACK`；plist 已删除、`sudo launchctl list com.github.blue126.remotecc` 报找不到；`ifconfig -l` 与 `netstat -rn -f inet` 与安装前相同 |
| verify 失败 | 隧道能起来但让 verify 失败（例如测试 Hub 的桌面证书换成另一张） | `INSTALLED_VERIFY_FAILED`，JSON 的 `verify` 为 verify 的码（如 `TLS_PIN_FAILED`），终端里有 `Connection check: Certificate fingerprint mismatch (TLS_PIN_FAILED): …` 与 `What to do: …`，末行指向 install.log；服务仍在运行；恢复后重跑 install 得 `INSTALLED` |
| install.log | `sudo ls -la "$ROOT/logs/install.log"`；`sed -n 2p ~/.remotecc/<device_id>/client-key | sudo grep -cFf /dev/stdin "$ROOT/logs/install.log"`（私钥经管道传入，不上命令行） | `-rw-------` root；每次运行一段，每行一个 JSON 对象（`time`、`level`、`msg`、`component` 为 `install`），末行的 `msg` 为 `result <码>`（旧版本留下的文本行原样保留）；grep 计数为 0（不含私钥） |
| 手动运行 daemon | 员工身份运行 `bin/remotecc daemon` | `NEEDS_ADMIN`，终端里有一行英文指向 `sudo remotecc install`（守护进程由系统服务运行） |

完成本节后，第二节各项即可执行。

## 一（再续）、旧隧道发现与归属核对（3.1）

同一台测试 Mac，先用 bootstrap（`onboarding/scripts/unix.sh setup`）以测试设备的 v2 设备包起好旧 wg-quick 隧道（默认状态根 `~/EmployeeWorkspace/devices/oci-hub/`），再用同一 `device_id`、换发新密钥的 v3 测试包运行 install。下面的 `<tunnel>` 是 v3 manifest 的 `tunnel_name`，`<GATEWAY>` 是 `ssh_gateway`。每项前后各记一次 `ifconfig -a`、`netstat -rn -f inet`、`sudo ls -la /var/run/wireguard`、`ls -laR ~/EmployeeWorkspace/devices` 与 `shasum ~/EmployeeWorkspace/devices/oci-hub/<device_id>/*`，并保留 install 的 `--json` 输出与 `sudo cat "$ROOT/logs/install.log"`。本节只核对发现与核对；认出旧隧道之后的拆除、切换与回滚见下一节（3.2），install 的最终码在那里核对。

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 认出本设备旧隧道 | 旧隧道运行中（`sudo cat /var/run/wireguard/<tunnel>.name` 得 `utunN`），运行 `sudo bin/remotecc install --allow-dev-build --json` | 不是 `TUNNEL_CONFLICT`、`ROUTE_CONFLICT`；`install.log` 有一行 `legacy tunnel <tunnel> on utunN is this device's and can be restored; it is stopped once the install directory is prepared`；旧状态目录内容与 `shasum` 不变；`install.log` 与保存的 `--json` 输出中都没有旧 `wg.key` 内容（`sudo grep -cFf ~/EmployeeWorkspace/devices/oci-hub/<device_id>/wg.key "$ROOT/logs/install.log"` 与 `grep -cFf ~/EmployeeWorkspace/devices/oci-hub/<device_id>/wg.key <保存的输出文件>` 均为 0；私钥不出现在命令行上） |
| 旧公钥不符 | 备份旧 `manifest.json`，把其中 `client_wireguard_public_key` 换成另一个合法公钥（如 `wg genkey \| wg pubkey` 的输出），旧隧道保持运行，运行 install；之后恢复备份 | `TUNNEL_CONFLICT`，detail（`--verbose`）写 `utunN` 与 `interface public key`，不含任何密钥；安装目录、员工文件、`~/.ssh/config`、旧隧道均不变；`sudo launchctl list com.github.blue126.remotecc` 与运行前一致 |
| 无运行中的同名隧道 | 重启 Mac（wg-quick 隧道随之消失，`.name` 可能残留），把旧 `manifest.json` 改坏（`chmod 000` 或写入 `{`），运行 install；之后恢复 | 不报 `TUNNEL_CONFLICT`，旧状态目录的损坏不影响 install；`install.log` 中没有 `legacy tunnel` 一行 |
| 首次安装时地址被占（`ROUTE_CONFLICT`） | 未装 remotecc、无旧隧道时，另起一条与本设备无关的 wg-quick 隧道，其 `AllowedIPs` 含 `<GATEWAY>/32`（或 `Address` 用设备地址），运行 install；之后停掉它 | `ROUTE_CONFLICT`，detail 写那条隧道的 `utunM`；安装目录不存在或不变，未注册服务（`sudo launchctl list com.github.blue126.remotecc` 报找不到），员工文件不变；那条隧道仍在运行，路由不变 |
| 重装时地址被占（`ROUTE_CONFLICT`） | remotecc 已装好且守护进程运行、隧道 up 后，另起上一项那条隧道（它起不来或路由冲突也无妨，只要 `<GATEWAY>` 的路由或地址被它占着），再运行 install | `ROUTE_CONFLICT`，detail 写 `utunM` 并说明守护进程已重新启动；`sudo launchctl list com.github.blue126.remotecc` 有新 pid；`versions/`、`current`、`wg.key`、`device.json`、`state.json`、`antirollback.json` 与运行前相同（`sudo shasum`），只有 `install.log` 多了一段；员工文件不变；那条隧道未被改动。停掉它后守护进程自行恢复隧道 |
| 重装时只有自己的接口 | remotecc 已装好且隧道 up、无其他隧道，再运行 install | 不报 `ROUTE_CONFLICT`，照常完成 |


## 一（再续）、迁移安装与失败回滚（3.2）

与 3.1 同一台测试 Mac、同一 bootstrap 旧隧道与 v3 测试包，在真实老员工的 Mac（或按老员工方式由 bootstrap 装好的测试 Mac）上做；需要 sudo，由负责人安排。`<tunnel>`、`<GATEWAY>` 同上节，`<alias>` 是 bootstrap 写入的 ssh 别名，`<old>` 是旧状态目录 `~/EmployeeWorkspace/devices/oci-hub/<device_id>`。每项开始前把下列快照存进一个新目录 `$E`，结束后再存一份比较：

```sh
E=~/acceptance-3.2/$(date -u +%Y%m%dT%H%M%SZ)-before; mkdir -p "$E"
netstat -rn -f inet > "$E/routes"
ifconfig -a > "$E/ifconfig"
sudo ls -la /var/run/wireguard > "$E/wireguard-run"
ls -laR ~/EmployeeWorkspace/devices > "$E/legacy-ls"; shasum <old>/* > "$E/legacy-shasum"
cp ~/.ssh/config "$E/ssh_config"
pgrep -fl wireguard-go > "$E/wireguard-go" || true
sudo launchctl list "$LABEL" > "$E/launchd" 2>&1 || true
```

保留 install 的 `--json` 输出与 `sudo cat "$ROOT/logs/install.log"`。每项结束都核对：`install.log` 与保存的输出中没有旧私钥（`sudo grep -cFf <old>/wg.key "$ROOT/logs/install.log"` 与 `grep -cFf <old>/wg.key <保存的输出文件>` 均为 0，私钥不上命令行）；`sudo ls -d /private/tmp/remotecc-legacy-*` 找不到（交给 wg-quick 的临时配置已删）；`<old>` 的 `ls -laR` 与 `shasum` 与运行前相同（失败各项不归档、不删旧 Include；迁移成功后的归档与 Include 清理见下一节 3.3）。

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 迁移成功 | 旧隧道运行中，运行 `sudo bin/remotecc install --allow-dev-build --json` | `INSTALLED`；`install.log` 依次有 `stopping legacy tunnel <tunnel> on utunN`、`legacy tunnel stopped`、`daemon started`、`tunnel up`；`/var/run/wireguard/<tunnel>.name` 已不在，`utunN` 不在 `ifconfig` 中，守护进程的 utun 持有设备地址；`~/.ssh/config` 首部是 remotecc 托管段，其后是旧内容，只少了旧 Include（3.3）；`ssh <alias>` 进入工作区；`remotecc verify` 得 `CONNECTION_VERIFIED` |
| 工具不合格则不开始 | 旧隧道运行中，`sudo chmod g+w "$(readlink -f /opt/homebrew/bin/wg-quick)"`（Intel 为 `/usr/local/bin`），运行 install；之后 `chmod g-w` 恢复 | `INTERNAL_ERROR`，detail（`--verbose`）写 `could not be restored should the migration fail, so nothing was changed` 与 `wg-quick`；旧隧道仍在 `utunN` 上运行，安装目录不存在或不变，未注册服务，员工文件与 `~/.ssh/config` 不变 |
| 旧配置被改过 | 备份 `<old>/<tunnel>.conf`，在 `[Interface]` 段末加一行 `PostUp = /usr/bin/true`，运行 install；之后恢复备份 | `TUNNEL_CONFLICT`，detail 写 `<tunnel>.conf` 与 `PostUp`，不含任何密钥；其余同上一项（零改动），`/usr/bin/true` 未以 root 运行（install 从不把原文件交给 wg-quick） |
| 新隧道起不来时恢复旧隧道 | 旧隧道运行中，用 pf 锚点挡住到 Hub 端点 UDP 51824 的出站（同 1.13 回滚测试的 `com.apple/remotecc-test`），运行 install；等它返回后立即清掉 pf 规则 | 约 2 分钟后 `INSTALL_ROLLED_BACK`；detail 依次写 `TUNNEL_DOWN`、`the daemon service was stopped and removed`、`the legacy tunnel <tunnel> was restored`；`install.log` 有 `stopping legacy tunnel`、`rolling back`、`legacy tunnel <tunnel> restored`；`sudo launchctl list "$LABEL"` 找不到，plist 不在；`/var/run/wireguard/<tunnel>.name` 又在，install 退出后 `pgrep -fl wireguard-go` 仍有旧隧道的 wireguard-go；清掉 pf 后 30 s 内 `sudo "$(command -v wg)" show "$(sudo cat /var/run/wireguard/<tunnel>.name)" latest-handshakes` 有新握手，`ssh <alias>` 进入工作区；`netstat -rn -f inet` 与运行前一致（utun 编号变了时，只有该编号不同）；`cmp ~/.ssh/config "$E/ssh_config"` 无差异 |
| 停旧隧道后 install 被强杀 | 同上一项挡住 Hub，install 的 `install.log` 写出 `stopping legacy tunnel` 后（另开终端 `sudo tail -f "$ROOT/logs/install.log"`），`sudo pkill -9 -f 'remotecc install'`；清掉 pf 规则 | 此时旧隧道已停、新服务可能已注册。恢复方法任选其一并核对能 `ssh <alias>`：（1）再次运行 `sudo remotecc install`：旧隧道已不在运行，按无旧隧道安装，得 `INSTALLED`；（2）回到旧隧道：在终端运行一次 `sudo remotecc uninstall --verbose`（不加 `--json`；这个状态无法重建，只运行这一次），从这一份输出核对：`OK`，有 `Legacy tunnel: stopped; its files from the bootstrap script are still there.` 一行与 `Next step: To connect the old way, run the connect command of the bootstrap script, or install remotecc again with the device bundle.`；再运行 bootstrap 的 `connect`。旧状态目录与旧配置不变，两种方法都可用。强杀若落在 wg-quick 运行期间，`sudo ls -d /private/tmp/remotecc-legacy-*` 可能还有一个含私钥的临时目录：先核对它在，再由所选方法删除它（方法 1 的 install 拿到安装锁后、改动任何东西之前删除它，把方法 1 的命令改为 `sudo remotecc install --verbose`，从它的 Detail 核对，`install.log` 里也有同一行；方法 2 就是上面那次卸载，从同一份输出的 Detail 核对）：Detail 有 `temporary configurations of the legacy tunnel: removed /private/tmp/remotecc-legacy-…`，之后该命令找不到。不再手工 `rm -rf` |

## 一（再续）、归档旧状态与 Include 清理（3.3）

与 3.1、3.2 同一台 Mac、同一 bootstrap 旧隧道与 v3 测试包，可与 3.2 的“迁移成功”一项合并做（同一次 install）。`<old>`、`<alias>` 同上节，`<archive>` 是 `~/EmployeeWorkspace/devices/oci-hub/.archive`。运行前除 3.2 的快照外再存：

```sh
ls -la <old> > "$E/old-ls"; ls -la <archive> > "$E/archive-ls" 2>&1 || true
```

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 迁移成功后归档 | 旧隧道运行中，运行 `sudo bin/remotecc install --allow-dev-build --json` | `INSTALLED`；`<old>` 已不在；`ls -la <archive>` 多了一个 `<device_id>-<YYYYMMDD-HHMMSS>`（UTC 时间，与 install 结束时刻相差不超过几分钟），`drwx------`、属员工；`ls -la <archive>/<device_id>-<时间>` 不含 `client-key`、`wg.key`、`<tunnel>.conf`，其余文件（`manifest.json`、`known_hosts`、`ssh_config`、`bundle.sha256`，有则 `endpoint`）与 `$E/legacy-shasum` 中同名文件的 `shasum` 相同；`grep -rl 'PRIVATE KEY-----' <archive>` 与 `grep -rli '^[[:space:]]*privatekey[[:space:]]*=' <archive>` 都没有本设备归档里的文件；`diff "$E/ssh_config" ~/.ssh/config` 只有文件开头的一处改动：原第 1 行 `Include "<old>/ssh_config"`（bootstrap 总把它放在首行）被换成 remotecc 托管段的三行，其后各行不变；旧状态根目录与 `.workspace-onboarding` 仍在；`install.log` 有 `legacy Include of <old>/ssh_config removed`、各个 `removed <old>/…`、`archived to <archive>/<device_id>-<时间>`；`ssh <alias>` 仍进入工作区（别名已由托管段提供） |
| 以前换发留下的旧归档 | 若 `<archive>` 里本来就有本设备以前换发留下的 `<device_id>-<时间>`（bootstrap 的 `reissued`），运行前记下其 `ls -la`；没有则跳过 | 运行后该目录仍在，`client-key`、`wg.key`、旧 `.conf` 已删，其余文件不变；别的设备 ID 的归档 `ls -la` 不变 |
| 再次运行 | 上一项之后再运行一次 install | `INSTALLED`；`~/.ssh/config` 与上一项结束时相同（`cmp`），`<archive>` 的条目不变 |
| verify 失败不归档 | 与 3.2 的 verify 失败做法相同（若做） | `INSTALLED_VERIFY_FAILED`；`<old>` 的 `ls -la` 与 `shasum` 与运行前相同，旧 Include 仍在 |

## 一（再续）、卸载（3.4）

同一台测试 Mac，不需要旧隧道：先按第一（续）节装好（`sudo bin/remotecc install --allow-dev-build <测试设备包>`），`remotecc verify` 得 `CONNECTION_VERIFIED`。`<id>` 是设备 ID，`<gw>` 是设备包的 GATEWAY，`$E` 是存放快照的目录（`mkdir -p "$E"`）。卸载前存快照：

```sh
sudo shasum "$ROOT/antirollback.json" > "$E/ar-before"
cp ~/.ssh/config "$E/ssh-before"; tail -n +4 ~/.ssh/config > "$E/ssh-tail"
ifconfig -l > "$E/ifaces-before"; netstat -rn -f inet > "$E/routes-before"
sudo ls -la "$ROOT" > "$E/root-before"
```

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 未提权 | 员工身份运行 `bin/remotecc uninstall` | `NEEDS_ADMIN`；终端里有 `Run: sudo remotecc uninstall` 与注册表的 `Next step: Run the same command again with administrator rights; the output shows the command to copy.`；`--json` 时 `"command":"sudo remotecc uninstall"`；`sudo launchctl list "$LABEL"` 仍有 pid，`sudo ls -la "$ROOT"` 与 `$E/root-before` 相同 |
| 多余参数 | `sudo bin/remotecc uninstall x` | `INVALID_ARGUMENT`，什么都没变（同上一项的核对） |
| 正常卸载 | `sudo bin/remotecc uninstall --json`；终端输出（不加 `--json`）在另一次完整安装后再卸载一次时核对 | `OK`，JSON 含 `"stage":"uninstalled"` 与 `"archive":"<home>/.remotecc/.archive/<id>-<YYYYMMDD-HHMMSS>"`（UTC），终端里有 `Employee files archived to: …`；`sudo launchctl list "$LABEL"` 报找不到，`ls /Library/LaunchDaemons/$LABEL.plist` 不在；`ifconfig -l` 与 `$E/ifaces-before` 相比少了守护进程的 utun，`ifconfig` 中没有持有设备地址的 utun；`netstat -rn -f inet \| grep <gw>` 没有到网关的路由；`sudo ls -la "$ROOT"` 只剩 `antirollback.json`、`install.lock`、`daemon.lock`；`sudo shasum "$ROOT/antirollback.json" \| cmp - "$E/ar-before"` 无差异；`cmp ~/.ssh/config "$E/ssh-tail"` 无差异（只少了托管段三行，权限 `stat -f %Lp` 不变）；`~/.remotecc/<id>` 已不在，`ls -la <archive>` 为 `drwx------`、属员工，只有 `known_hosts`、`ssh_config`，没有 `client-key`；`grep -rl 'PRIVATE KEY-----' ~/.remotecc/.archive` 没有输出 |
| 卸载输出不含私钥 | 正常卸载的 `--json` 输出与加 `--verbose` 的终端输出存成文件后，用卸载前取的两份私钥逐一 `grep -cFf`：卸载前 `sed -n 2p <client-key> > "$E/ck2"` 与 `sudo cat "$ROOT/wg.key" > "$E/wgk"`，之后 `grep -cFf "$E/ck2" <输出文件>`、`grep -cFf "$E/wgk" <输出文件>`，用完删除这两个文件（私钥不上命令行） | 计数都为 0；detail 只有路径与原因 |
| 已经卸载 | 再运行一次 `sudo bin/remotecc uninstall --verbose` | `OK`，Detail 写 `already uninstalled`；`sudo ls -la "$ROOT"` 不变 |
| 回滚后卸载（3.5，需旧隧道） | 在 3.2 的 Mac 上做完“新隧道起不来时恢复旧隧道”一项（`INSTALL_ROLLED_BACK`，旧隧道已恢复）后，存 3.2 的快照与 `pgrep -fl wireguard-go`，运行 `sudo bin/remotecc uninstall --json`；终端输出（不加 `--json`）在另一次同样的回滚后再卸载一次时核对 | `OK`，JSON 含 `"stage":"uninstalled"`、`"legacy_tunnel":"running"` 与 `"archive"`；终端里有 `Legacy tunnel: still running; uninstall left it as it was.` 与 `Next step: The legacy tunnel still runs; you can keep connecting the old way.`；`/var/run/wireguard/<tunnel>.name` 仍在，旧隧道的 wireguard-go 的 pid 与卸载前相同（没有被停过再起），`ssh <alias>` 仍进入工作区；`<old>` 的 `ls -laR` 与 `shasum` 与卸载前相同，`ls -laR ~/EmployeeWorkspace/devices` 不变；`cmp ~/.ssh/config "$E/ssh_config"` 无差异（回滚前没写托管段，旧 Include 仍在）；`~/.remotecc/<id>` 已归档，归档里没有 `client-key`；`sudo ls -d /private/tmp/remotecc-legacy-*` 找不到；`sudo ls -la "$ROOT"` 只剩 `antirollback.json`、`install.lock`、`daemon.lock` |
| 卸载后装旧设备包或旧版本（可选） | 有比当前更早签发的同一设备包时运行 install；或用版本低于 `antirollback.json` 中 `highest_release` 的正式构建运行 install（记录为空时跳过） | 分别 `BUNDLE_SUPERSEDED`、`INSTALL_DOWNGRADE_REJECTED`，安装目录与员工文件不变；用当前设备包重装得 `INSTALLED`，`antirollback.json` 中记录不减少 |

## 一（再续）、同一台 Mac 上旧设备 ID 的清理（3.6）

同一台测试 Mac，不需要旧隧道。要同一员工的两个测试设备包，设备 ID 不同、都受客户端信任（下称设备 A、B，`<a>`、`<b>` 为设备 ID，`<alias-b>` 为 B 的别名）。`<dirs>` 是 `~/.remotecc`，`<arch>` 是 `<dirs>/.archive`，`$E` 同 3.4。先按第一（续）节装好 A（`sudo bin/remotecc install --allow-dev-build <A 的设备包>`），`remotecc verify` 得 `CONNECTION_VERIFIED`，再存快照：

```sh
tail -n +4 ~/.ssh/config > "$E/ssh-orig"       # A 装之前的 ~/.ssh/config
shasum <dirs>/<a>/known_hosts <dirs>/<a>/ssh_config | sed 's|  .*/|  |' > "$E/a-shasum"
```

下表各项按顺序在同一台 Mac 上做，前一项的结果是后一项的起点。

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 换装设备 B | `sudo bin/remotecc install --allow-dev-build --verbose <B 的设备包>`（不加 `--json`） | `INSTALLED`；`head -n 3 ~/.ssh/config` 是 B 的托管段（`Include "<dirs>/<b>/ssh_config"`），`grep -c 'BEGIN remotecc' ~/.ssh/config` 为 1，`tail -n +4 ~/.ssh/config \| cmp - "$E/ssh-orig"` 无差异；`<dirs>/<a>` 已不在；`ls -la <arch>` 有 `<a>-<YYYYMMDD-HHMMSS>`（UTC），`drwx------`、属员工，其中只有 `known_hosts`、`ssh_config`，没有 `client-key`（`(cd <arch>/<a>-* && shasum known_hosts ssh_config) \| cmp - "$E/a-shasum"` 无差异）；Detail 有 `other device <a>: <dirs>/<a> was archived to <arch>/<a>-…` 与 `~/.ssh/config: the managed block was removed from … (device <a>)`，`install.log` 有同样两行；`ssh <alias-b>` 进入工作区 |
| 再次运行 | 同一命令再运行一次 | `INSTALLED`；`~/.ssh/config` 与上一项结束时 `cmp` 无差异，`ls -la <arch>` 不变；Detail 没有 `other device` |
| 目录不安全时不动 | `mkdir <dirs>/<b>/sub; ls -laR <dirs>/<b> \| grep -v ' \.\.$' > "$E/b-ls"`（去掉 `..` 一行：装回 A 时 `<dirs>` 里会新建 A 的目录，`..` 的链接数和时间必然变），再装回 A：`sudo bin/remotecc install --allow-dev-build <A 的设备包>`（此时 B 是其他设备） | `STATE_PATH_UNSAFE`；终端里 `Next step: The tunnel is installed and verified, but <dirs>/<b>, the employee state directory of device <b> used on this Mac before, was not archived: <dirs>/<b>/sub is not a plain file. Fix that, then run the install again.`，不是注册表的下一步；`ls -laR <dirs>/<b> \| grep -v ' \.\.$' \| cmp - "$E/b-ls"` 无差异；`~/.ssh/config` 前三行是 A 的托管段，其后是 B 的托管段，再后与 `$E/ssh-orig` 相同；`ssh <A 的别名>` 进入工作区。之后 `rmdir <dirs>/<b>/sub`，不再运行 install，直接做下一项（两台设备的目录与托管段都在） |
| 卸载两台设备 | 用编辑器把 `~/.ssh/config` 里 B 的托管段三行原样移到文件最前（当前设备 A 的托管段不再在开头），再 `sudo bin/remotecc uninstall --json 2> "$E/uninstall-err"` | `OK`，JSON 的 `"archive"` 是 `<arch>/<a>-…`；`$E/uninstall-err` 有 `other device <b>: <dirs>/<b> was archived to <arch>/<b>-…` 与 `~/.ssh/config: the 2 managed blocks were removed from … (devices <b>, <a>)`，没有 `SSH_CONFIG_UNSAFE`；`cmp ~/.ssh/config "$E/ssh-orig"` 无差异；`ls -a <dirs>` 只剩 `.archive`（与员工自己放的文件）；`ls -la <arch>` 有三个归档（`<a>` 两个、`<b>` 一个），都是 `drwx------`、属员工，`find <arch> -name client-key` 没有输出，`grep -rl 'PRIVATE KEY-----' <arch>` 没有输出；`sudo ls -la "$ROOT"` 只剩 `antirollback.json`、`install.lock`、`daemon.lock` |

## 一（再续）、状态目录从原来的位置搬到 ~/.remotecc

v0.6.0 及更早的版本把员工状态目录放在 `~/EmployeeWorkspace/remotecc/<设备ID>`，现在的默认位置是 `~/.remotecc/<设备ID>`。同一台测试 Mac，不需要旧隧道。先用一个旧版本安装，`remotecc verify` 得 `CONNECTION_VERIFIED`。`<id>` 是设备 ID，`<old>` 是 `~/EmployeeWorkspace/remotecc`，`<new>` 是 `~/.remotecc`，`<alias>` 是设备的 ssh 别名，`$E` 同 3.4。开始前 `tail -n +4 ~/.ssh/config > "$E/ssh-orig"`。各项按顺序做：

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 只更新，不搬 | 更新到新版本（`remotecc apply-update`，或按 4.13 的办法放入），再运行 `remotecc verify`、`ssh <alias>` | `CONNECTION_VERIFIED`，能进入工作区；`sudo grep employee_state_dir "$ROOT/state.json"` 仍是 `<old>/<id>`，`ls -la <old>/<id>` 不变，没有 `<new>/<id>` |
| 重装，清理失败 | `mkdir <old>/<id>/sub`，用新版本运行 `sudo remotecc install --verbose` | `STATE_PATH_UNSAFE`；`Next step:` 写明 `<old>/<id>` 没有归档和原因；Detail 有 `<old>/<id>, the earlier employee state directory of this device, may still hold a private key`；`<new>/<id>` 有三个文件；`~/.ssh/config` 最前是 `<new>/<id>` 的托管段，其后是 `<old>/<id>` 的托管段；`ssh <alias>` 进入工作区 |
| 再次重装，搬完 | `rmdir <old>/<id>/sub`，再运行一次 `sudo remotecc install --verbose` | `INSTALLED`；`sudo grep employee_state_dir "$ROOT/state.json"` 是 `<new>/<id>`；`<old>/<id>` 已不在，`<old>/.archive/<id>-<YYYYMMDD-HHMMSS>` 为 `drwx------`、属员工，只有 `known_hosts`、`ssh_config`；`grep -rl 'PRIVATE KEY-----' <old>` 没有输出；`grep -c 'BEGIN remotecc' ~/.ssh/config` 为 1，`tail -n +4 ~/.ssh/config \| cmp - "$E/ssh-orig"` 无差异；`ssh <alias>` 进入工作区 |
| 卸载 | `sudo remotecc uninstall --json` | `OK`，`"archive"` 在 `<new>/.archive/` 下；`cmp ~/.ssh/config "$E/ssh-orig"` 无差异；`find <new> <old> -name client-key` 没有输出 |
| 卸载原来位置的设备 | 旧版本低于已见最高版本，先按下一节末尾的说明删掉 `antirollback.json`（只在测试 Mac 上）；重新装旧版本，做到“只更新，不搬”一项，再 `sudo remotecc uninstall --json` | `OK`，`"archive"` 在 `<old>/.archive/` 下，里面没有 `client-key`；`~/.ssh/config` 没有托管段；没有 `<new>/<id>` |

## 一（再续）、发布签名核对与防降级（4.6）

第一次正式发布转公开之前做一次：负责人按管理员手册 6.1 签好草稿的清单，把程序、`remotecc-release.json`、`remotecc-release.json.minisig` 放在测试 Mac 上员工自己的一个目录里（下称 `$T`，版本为 `X.Y.Z`），`~/Downloads` 放测试员工的设备包。开始前这台 Mac 上没有装 remotecc，也没有 `antirollback.json`。“零改动”用第一（补）节的 `snap` 比较。各项按顺序做：

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 缺文件 | 把清单移走后 `sudo "$T/remotecc" install --verbose`，再移回；签名同样做一次 | `BINARY_SIGNATURE_INVALID`，Detail 指出缺哪个文件；零改动 |
| 程序不符 | `cp "$T/remotecc" "$T/changed"; printf x >> "$T/changed"`（改新的副本：运行过的程序改动后，可能被系统以 `Killed: 9` 终止），运行 `sudo "$T/changed" install --verbose`，加 `--allow-dev-build` 再运行一次，之后删掉 `$T/changed` | 两次都是 `BINARY_SIGNATURE_INVALID`；零改动 |
| 从员工的目录安装 | `sudo "$T/remotecc" install` | `INSTALLED`，没有关于目录的警告；`versions/X.Y.Z/` 有三个文件，程序 0755、清单与签名 0644，都属 root，与 `$T` 里的相同（`sudo cmp`）；`sudo cat "$ROOT/antirollback.json"` 的 `highest_release` 是 `X.Y.Z` |
| 从安装目录重装 | `sudo "$ROOT/current/remotecc" install` | `INSTALLED` |
| 拒绝更低的版本 | `sudo bin/remotecc install --allow-dev-build`（开发构建） | `INSTALL_DOWNGRADE_REJECTED`；零改动 |
| 卸载 | `sudo "$ROOT/current/remotecc" uninstall` | `OK`；`sudo ls -la "$ROOT"` 只剩 `antirollback.json`、`install.lock`、`daemon.lock`，没有 `versions/` |

**再装开发构建。** 装过发布版之后，开发构建低于已见最高版本，会一直被拒绝，卸载也不清除这个记录。测试 Mac 上先卸载，再 `sudo rm "$ROOT/antirollback.json"`，然后安装。先删记录再卸载不行：有安装而没有记录时，install 与 uninstall 都会报错。员工的电脑上不要这样做：这个记录挡住旧版本和旧设备包。

## 一（再续）、自更新（4.13）

更新、自动退回和拒绝伪造版本，在真的 Mac 上以 root 走一遍。第一个签名版本公开之前做，改过客户端的更新、验签、安装或守护进程后重做。

**测试版本。** 用待发布的源码在本机构建，只换两处：内置的发布公钥换成一次性的测试公钥；C、D 收到的 Hub 公钥翻转一位，所以没有握手。版本号高于公开的版本，低于下一个正式版本，从 A 到 F 依次升高。每个版本配清单，用测试私钥签名，签完就删掉私钥。它们只留在本机，不上传。

| 版本 | 是什么 |
| --- | --- |
| A | 正常，更新的起点 |
| B | 正常 |
| C | 永远连不上 |
| D | 只在试运行（第一个参数是 `__trial`）时连得上 |
| F | 正常，但清单由另一把测试密钥签名；另有 `make installer` 生成的 `install.sh` |

**放入一个版本。** 下载地址写死在程序里，所以测试版本用手放进去：停下守护进程（`sudo launchctl unload <plist>`），清空 `$ROOT/staged/`，把程序（0755）、`remotecc-release.json` 和 `.minisig`（0644）放进去，都属 root，再启动（`sudo launchctl load <plist>`）。守护进程启动时按与下载相同的规则检查它们。是否接受了，看 `remotecc check-update --json` 的 `pending_update`：公开的版本不是测试密钥签的，所以它的 `code` 是 `UPDATE_SIGNATURE_INVALID`，但不影响已经放入的版本。

**开始前：** 装着公开的版本，`remotecc verify` 得 `CONNECTION_VERIFIED`，“下载”里有这台设备的 v3 设备包，并把现在的程序、清单和签名存一份。中途不要换网络，也不要让电脑睡眠。这些由两个脚本做：`scripts/make-test-versions` 生成测试版本，`scripts/test-mac-update` 逐项核对，最后恢复，共约 10 分钟。发布新版本后，先改脚本里的起点 `START`，必要时改测试版本号。各项按顺序做，有一项不符就停，直接做最后一项：

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 公开的版本由别的密钥签名 | 从 A 的目录安装 A，运行 `remotecc check-update --json` | `UPDATE_SIGNATURE_INVALID`，`pending_update` 是 `null`；仍是 A，`staged/` 里没有文件 |
| 更新成功 | 放入 B，运行 `remotecc apply-update --json` | `OK`；`daemon_version` 是 B，`update_problem` 是 `null`；`daemon.log` 有 `update_self_check_passed` |
| 试运行失败 | 放入 C，`apply-update`，再 `apply-update` 一次 | 两次都在约 2 分钟后得 `UPDATE_TRIAL_FAILED`；仍是 B，`last_handshake` 是新的。第一次以后 `pending_update` 仍是 C，`antirollback.json` 的 `failed_releases` 有 C，`rejected_releases` 没有；第二次以后 `pending_update` 是 `null`，`rejected_releases` 有 C |
| 自检失败，自动退回 | 放入 D，`apply-update`；退回后再放入、再 `apply-update` 一次 | 两次都是 `OK`；约 4 分钟内 `daemon_version` 回到 B，`update_problem` 是 `UPDATE_ROLLED_BACK`，`remotecc` 的状态页有“更新已回退”；`daemon.log` 有 `update_rolled_back`。第一次有 `update_suspected`，`failed_releases` 有 D；第二次有 `update_rejected`，`rejected_releases` 有 D |
| 不再尝试 | 再放入一次 D | `daemon.log` 有 `update_discarded`；`pending_update` 是 `null`，`apply-update` 得 `UPDATE_BUSY`；仍是 B |
| 伪造签名，install | 在 F 的目录里运行 `sudo ./remotecc install` | `BINARY_SIGNATURE_INVALID`；安装目录、plist、`~/.ssh/config` 不变（守护进程自己写的 `daemon.log` 除外） |
| 伪造签名，安装脚本 | 运行 F 的 `install.sh`，`curl` 用从本机取文件的替身 | 退出码不是 0，`BINARY_SIGNATURE_INVALID`；仍是 B，守护进程没有重新启动过 |
| 恢复 | 用装着的程序卸载，再删 `$ROOT/antirollback.json`、`/usr/local/bin/remotecc-release.json` 与 `.minisig`、测试版本，然后运行公开的安装命令；下载不了时，用存好的那份安装 | `INSTALLED`；`daemon_version` 是公开的版本，`verify` 通过；`highest_release`、`rejected_releases` 和 `failed_releases` 里没有测试版本，`versions/` 里只有公开的版本 |

0.6.0 第一次失败就拒绝，也没有 `failed_releases`；下面 2026-12-31 的记录是按那种做法测的，“公开的版本由别的密钥签名”一项当时是“没有清单的 Release”。

状态目录也会跟着变：A 把 0.6.0 的 `~/EmployeeWorkspace/remotecc/<device_id>` 搬到 `~/.remotecc/<device_id>`，恢复成 0.6.0 以后又回到原处。归档（不含私钥）留在 `~/EmployeeWorkspace/remotecc/.archive` 和 `~/.remotecc/.archive`。

中途换了网络或断过网时，C（以及 D 的试运行）会得到 `NO_RECENT_HANDSHAKE`、`TUNNEL_DOWN` 或 `ROUTE_CONFLICT`，D 会退回，但没有 `update_rejected` 或 `update_suspected`：不算失败，也不能算通过，网络稳定后重做这一项。

**正式版本之间的更新。** 装着一个签名的正式版本，下一个正式版本公开以后做一次，这次由客户端自己从 GitHub 下载：

| 项 | 做法 | 核对 |
| --- | --- | --- |
| 真实更新 | 用 mosh 进入工作区，在里面运行每秒加一的计数器；在本机运行 `remotecc check-update --json`，再运行 `remotecc apply-update --json` | 都是 `OK`；`daemon_version` 是新版本，`update_problem` 是 `null`；同一个 mosh 会话继续计数，没有从头开始 |

## 二、安装后的守护进程

以下各项要求守护进程已由安装注册并运行（Story 1.13 的 `sudo remotecc install --allow-dev-build <测试设备包>`）；安装角色完成前只能做第一节。

### 1. 被杀后 10 s 内重新可连

```sh
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
sudo launchctl list "$LABEL" | grep '"PID"'      # 记下 pid
sudo -v                                          # 先缓存 sudo 凭据，免得计时中途询问密码
sudo kill -9 <pid>; start=$(now); ok=; t=
while [ "$(echo "$(now) - $start < 15" | bc)" = 1 ]; do
  # 在 status 的回复（"id":"1"）到达时取时间，而不是等 nc 退出
  t=$(printf '{"v":"1.0"}\n{"id":"1","cmd":"status"}\n' | sudo nc -U -w 2 "$SOCK" |
    while IFS= read -r l; do case $l in *'"id":"1"'*) case $l in *'"code":"OK"'*) now; break;; esac;; esac; done)
  if [ -n "$t" ]; then ok=1; break; fi
  sleep 0.2
done
echo "ok=${ok:-no} $(echo "${t:-$(now)} - $start" | bc) s"
sudo launchctl list "$LABEL" | grep '"PID"'      # 新 pid
```

- 通过：打印 `ok=1`，秒数（精确到毫秒）不超过 10，且新 pid 与旧 pid 不同。`ok=no` 表示 15 s 内没有重新可连，不通过。
- 守护进程须已运行超过 10 s 再 kill（见上节的 `ThrottleInterval`）。
- 同时核对 `daemon.log` 没有 `ALREADY_RUNNING` 一类的启动失败，`run/` 下没有新增的 `.stage-*` 残留。

### 2. 停在登录窗口时已经握手

1. 测试 Mac 关闭自动登录，网络在登录前就可用：用有线网络，或把 Wi-Fi 存进系统钥匙串（System keychain），否则登录前没有网络，此项无从判断。FileVault 开启时，预启动解锁屏不是登录窗口：解锁前 LaunchDaemon 不运行，解锁的账号通常直接登录。此时用 `sudo fdesetup authrestart` 重启以跳过预启动解锁，或在 FileVault 关闭的测试机上做（是否停在登录窗口以实测为准，记入结果）。
2. 重启，停在登录窗口不少于 3 分钟，记下登录的时刻，然后登录。
3. 登录后：

```sh
sysctl kern.boottime                             # 本次开机时刻（本地时间与 Unix 秒）
sudo grep '"msg":"first_handshake"' "$ROOT/logs/daemon.log" | tail -n 5
last -1 "$USER"                                  # 本次登录时刻（本地时间，精确到分钟）
```

- 通过：晚于 `kern.boottime` 的第一条 `first_handshake`（即本次开机后的第一条）的 `time`（UTC）早于登录时刻，且两者相差与在登录窗口停留的时间大致相符。早于开机时刻的条目属于上次开机，不算。
- 不通过时一并保留 `.err.log` 与 `daemon.log` 的开机后部分。

### 3. 只有 WireGuard 的 UDP

```sh
pid=$(sudo launchctl list "$LABEL" | sed -n 's/.*"PID" = \([0-9]*\);.*/\1/p')
if [ -z "$pid" ]; then
  echo "launchd lists no pid for $LABEL: the daemon is not running"
else
  sudo lsof -nP -a -p "$pid" -i                  # 网络 socket
  sudo lsof -nP -a -p "$pid" -U                  # 本地 socket
fi
```

- 没有 pid 时此项不通过，不运行 `lsof`。
- 通过：`-i` 只列出 UDP（WireGuard 的 socket），没有任何 TCP 或处于 `LISTEN` 的条目；`-U` 只见控制端点及其已接受的连接。
- 在隧道已建立、且有一个控制连接打开时各看一次。

### 4. 真实 `up` 完成

补上 1.9（下 A）延后的核对：`Deps.OpenTUN` 打开的设备能经同一个 `Deps.NetConfig` 配置。

```sh
D=$(mktemp -d)
printf '{"v":"1.0"}\n{"id":"1","cmd":"down"}\n' | sudo nc -U -w 30 "$SOCK"
netstat -rn -f inet > "$D/routes.before"; scutil --dns > "$D/dns.before"; ifconfig -l | tr ' ' '\n' | sort > "$D/ifaces.before"
printf '{"v":"1.0"}\n{"id":"2","cmd":"up"}\n'   | sudo nc -U -w 130 "$SOCK"
printf '{"v":"1.0"}\n{"id":"3","cmd":"status"}\n' | sudo nc -U -w 2 "$SOCK"
netstat -rn -f inet > "$D/routes.after";  scutil --dns > "$D/dns.after";  ifconfig -l | tr ' ' '\n' | sort > "$D/ifaces.after"
comm -13 "$D/ifaces.before" "$D/ifaces.after"    # 新出现的接口：应恰好一个 utun
diff "$D/routes.before" "$D/routes.after"        # 路由变化
diff "$D/dns.before" "$D/dns.after" && echo "DNS unchanged"
ifconfig <新 utun>
```

- 通过：`up` 的响应 `code` 为 `OK`；`status` 的 `tunnel` 为 `up`、`last_handshake` 非空；`comm` 恰好列出一个新 utun，它有设备地址与网关的点对点地址；路由的 `diff` 只多出经该 utun 到网关的一条主机路由（`/32`），没有删除或改动的行，默认路由不变（`down` 后若无关的路由自行变化，重做一次比较）；DNS 的 `diff` 为空并打印 `DNS unchanged`。把 `$D` 下的文件留作证据。
- `daemon.log` 中不得出现配置阶段的失败（例如设备未打开）；若 `up` 得 `INTERNAL_ERROR`，保留该段日志。

## 三、结果记录

| 项目 | 日期 | macOS | 提交 | 结果 | 证据位置 |
| --- | --- | --- | --- | --- | --- |
| 一、RootService | 2026-12-07 | 27.2.1 | 91ba879 | 通过 | 负责人开发机 `.realmac-evidence/`（不入库） root-tests-* |
| 一、utun 与路由 | 2026-12-07 | 27.2.1 | 91ba879 | 通过（4 项） | 负责人开发机 `.realmac-evidence/`（不入库） root-tests-* |
| 一、RootControl | 2026-12-07 | 27.2.1 | 6a28797 | 通过：员工可连，另一账号 `EACCES`。首跑失败是测试本身的问题：员工账号有 17 个附加组，超过 `setgroups` 上限 16，6a28797 修正 | 负责人开发机 `.realmac-evidence/`（不入库） root-control-*、reruns-* |
| 一、RootUserFS | 2026-12-07 | 27.2.1 | 91ba879 | 通过 | 负责人开发机 `.realmac-evidence/`（不入库） root-tests-* |
| 一、RootInstallCheck | 2026-12-07 | 27.2.1 | 91ba879 | 通过（8 项） | 负责人开发机 `.realmac-evidence/`（不入库） root-tests-* |
| 一（补）、install 校验零改动 | 2026-12-07 | 27.2.1 | 6a28797 | 通过 7 项（未提权、登记员工不明、开发构建未许可、找不到、不唯一、签名无效、状态目录不安全），快照均不变；安装目录不安全在安装后补做，`INSTALL_PATH_UNSAFE`。未做：被取代（没有同一设备、签发时间不同的两个包） | 负责人开发机 `.realmac-evidence/`（不入库） install-zero-change-*、reruns-*、install-more-* |
| 一（补）、install 准备阶段 | 2026-12-07 | 27.2.1 | 6a28797 | 通过：版本目录、`current`、0600 文件、`device.json` 不含 `wg.key`、plist。文件属组为 `admin`（继承自 `/Library/Application Support`，不可写，自检通过；2026-12-07 负责人决定按此修改清单）。中断后重跑通过；sudo 下的 PATH 通过。重装另一版本：2026-12-07 的 0.0.1 构建从员工可写的目录运行，得 `BINARY_SIGNATURE_INVALID`（Story 4.6 之前的位置检查，不是签名问题），2026-12-08 从 `/usr/local/bin` 补做通过，见下文“重装另一版本”一行。未做：读入后替换包（尽力而为项） | 负责人开发机 `.realmac-evidence/`（不入库） install-real-*、install-more-*、install-fix-* |
| 一（续）、install 安装结果与 ssh 配置 | 2026-12-07 | 27.2.1 | d4642d4 | 通过：员工文件、`~/.ssh/config` 普通文件与重复安装、三种不安全形态、写入失败、隧道起不来时回滚（Ctrl-C 与 Ctrl-\ 不打断）、verify 失败（`TLS_PIN_FAILED`）、install.log、手动 daemon。发现并修复（d4642d4）：install 只等 `up` 不等握手，首次安装必得 `NO_RECENT_HANDSHAKE`，Hub 不可达时不回滚。未做：verify 以员工身份运行的 `ps` 抽查 | 负责人开发机 `.realmac-evidence/`（不入库） install-real-*、rollback-check-and-verify-*、daemon-handshake.txt |
| 一（补）、终端输出（不加 `--json`） | 2026-12-07 | 27.2.1 | 3c4bf0a | 通过：`NEEDS_ADMIN`（给出提权命令）、参数错误（用法与错误参数）、`version`、`verify` 与 `verify --verbose`、`status`（守护进程未运行）、`DEV_BUILD_REFUSED`、真实安装回滚 `INSTALL_ROLLED_BACK`（中文结论、两条开发构建警告、下一步，末行指向 install.log；英文细节只在 install.log）；`--json` 在终端照旧输出 JSON。测完已清理：无安装目录、无 plist、`~/.ssh/config` 与原文件相同。`INSTALLED` 成功输出：2026-12-08 用发布版补做通过，见下文“发布版安装”一行 | 本工作区 `.realmac-evidence/`（不入库） terminal-output-* |
| 一（续）、发布版安装（终端输出与 `INSTALLED`） | 2026-12-08 | 27.2.1 | 发布版 v0.1.0（remotecc-client 标签 v0.1.0，962e9f4） | 通过：按 `client/README.md` 下载、`SHA256SUMS` 校验 `OK`、`sudo install` 到 `/usr/local/bin`；未提权得 `NEEDS_ADMIN`，`Run:` 一行给出 `sudo remotecc install <路径>`；`sudo remotecc install` 得 `INSTALLED`，终端里依次是 `✓ Installed: …`、`Employee:`、`Workspace:`、`Remote desktop:`、Login Items & Extensions 提醒、`Next step: Run remotecc to enter the workspace.`、`(result code INSTALLED)`，没有 JSON 与技术细节；install.log 记 `verify CONNECTION_VERIFIED`；之后 `verify`（终端与 `--json`）`CONNECTION_VERIFIED`，`status` 隧道 up。全部英文，只有 `status` 的 `Route: 默认线路` 是中文：线路名来自设备包（签发端 `wsctl/hub-bundle.py` 的 `ENDPOINT_NAME`），客户端照原样显示（2026-12-08 签发端改为 `default`，部署后新签发的包生效） | 本工作区 `.realmac-evidence/run2/`（不入库） 1-install-release-* |
| 一（补）、重装另一版本时先停后启 | 2026-12-08 | 27.2.1 | 发布版 v0.1.0 → d073018 的 `make build VERSION=0.1.1` | 通过：0.1.1 放在 `/usr/local/bin/remotecc-0.1.1`，守护进程运行 30 分钟后从那里 `sudo … install` 得 `INSTALLED`；launchd 日志先 `signaled service: Terminated: 15`、`removing service`（旧 pid 57182，`exit(0)`），再 `spawned`（新 pid 60043）；daemon.log 为 `tunnel_down`/`daemon_stopped` 后 `daemon_started`、`first_handshake`；`versions/` 只剩 `0.1.0` 与 `0.1.1`，`current` → `versions/0.1.1` | 本工作区 `.realmac-evidence/run2/`（不入库） 2-reinstall-0.1.1-* |
| 一（再续）、旧隧道发现与归属核对（3.1） |  |  |  | 未做：与 3.2 一起在老员工 Mac 上验（需 v3 设备包与 bootstrap 旧隧道） |  |
| 一（再续）、迁移安装与失败回滚（3.2） |  |  |  | 未做：同上 |  |
| 一（再续）、归档旧状态与 Include 清理（3.3） |  |  |  | 未做：同上，与 3.2 的迁移成功一项一起做 |  |
| 一（再续）、卸载（3.4） | 2026-12-16 | 27.2.1 | 开发构建 0.0.0-dev（客户端代码同 120bc6e；记录时检出 4e425e1） | 通过（一名测试员工）：未提权 `NEEDS_ADMIN`（终端 `Run: sudo remotecc uninstall`，`--json` 有 `"command"`），多余参数 `INVALID_ARGUMENT`，两者守护进程与安装目录不变；`uninstall --json` 得 `OK`、`"stage":"uninstalled"`、`archive` 为 UTC 时间戳；服务与 plist 不在，少了守护进程的 utun4 与到 192.0.2.10 的主机路由；安装目录只剩 `antirollback.json`、`install.lock`、`daemon.lock`，`antirollback.json` 不变；`~/.ssh/config` 只少托管段、权限不变；归档 0700、属员工、无 `client-key`、无私钥；输出和终端日志都不含 `client-key` 或 `wg.key`；再次卸载 `already uninstalled`；重装后终端输出有 `Employee files archived to:`。未做：“回滚后卸载”（3.5，需旧隧道，与 3.2 一起）；可选的卸载后装旧包或旧版本 | 本工作区 `.realmac-evidence/run3/`（不入库） run3-20261216T000531.log、snap/ |
| 一（再续）、同一台 Mac 上旧设备 ID 的清理（3.6） | 2026-12-16 | 27.2.1 | 同上 | 通过：A、B 是两个测试员工的设备包（wsctl 一名员工只有一个设备，客户端不比较员工 ID）。换装 B 得 `INSTALLED`，只剩 B 的托管段、其余逐字节不变，A 的目录归档（无 `client-key`，`known_hosts`、`ssh_config` 与原文件相同），detail 与 install.log 各有 `other device` 和托管段删除两行；再次运行无变化；B 的目录有子目录时装回 A 得 `STATE_PATH_UNSAFE`，下一步是那句专门的说明，`~/.ssh/config` 为 A、B、原文，B 的目录未归档，`ssh <A 的员工 ID>-vm` 可用；B 的托管段移到开头后卸载得 `OK`，两段都删（`the 2 managed blocks … (devices <B>, <A>)`），`~/.ssh/config` 与原文件相同，只剩 `.archive`，无私钥。脚本里 B 目录的 `ls -laR` 比对报 FAIL：原清单含 `..` 一行，装回 A 新建了 A 的目录，`..` 必然变；本次未能单独核对其余各行（测完已清理），清单已改为去掉 `..` | 同上 |
| 一（再续）、发布签名核对与防降级（4.6） | 2027-01-01 | 27.2.1 | 0.6.0 的草稿（镜像 a566a72），负责人用真私钥签的清单 | 通过 6 项：缺清单、缺签名都得 `BINARY_SIGNATURE_INVALID`，指出缺哪个文件，零改动；程序多一个字节，加不加 `--allow-dev-build` 都是 `BINARY_SIGNATURE_INVALID`，零改动；从员工的目录安装 `INSTALLED`，没有警告，三个文件的权限、属主和内容都对，`highest_release` 为 0.6.0；从安装目录重装 `INSTALLED`，`verify` 通过；开发构建 `INSTALL_DOWNGRADE_REJECTED`，零改动；卸载后只剩三个文件。负责人的日常 Mac 和他自己的设备包。同一天公开后，用安装命令装上公开的 0.6.0，`CONNECTION_VERIFIED`，程序与试装的相同 | 负责人开发机 `.realmac-evidence/`（不入库） mac-update-20270101T051904.105803Z |
| 一（再续）、自更新：测试版本（4.13） | 2026-12-31 | 27.2.1 | 05d3df1 | 通过 8 项：没有清单的 Release `UPDATE_FETCH_FAILED`，`pending_update` 为空；0.5.91 → 0.5.92 `OK`，有 `update_self_check_passed`；0.5.93 约 1.5 分钟后 `UPDATE_TRIAL_FAILED`，仍是 0.5.92，重新握手；0.5.94 切换后约 2 分钟自检失败，自动退回 0.5.92，`UPDATE_ROLLED_BACK`，状态页有“更新已回退”，有 `update_rolled_back`、`update_rejected`；再放入 0.5.94 得 `update_discarded`、`UPDATE_BUSY`；伪造签名的 install 与安装脚本都得 `BINARY_SIGNATURE_INVALID`，前者零改动，后者后台程序不变；恢复后是公开的 0.5.1，`verify` 通过，版本记录里没有测试版本。没有遇到网络变化，“重做这一项”没有用到 | 负责人开发机 `.realmac-evidence/`（不入库） mac-update-20261231T115049.992264Z |
| 一（再续）、自更新：测试版本，失败两次才拒绝（4.14） | 2027-01-02 | 27.2.1 | eb60486 | 通过 8 项，从公开的 0.6.0 开始：公开的清单得 `UPDATE_SIGNATURE_INVALID`，`pending_update` 为空；0.6.91 → 0.6.92 `OK`，有 `update_self_check_passed`；0.6.93 两次都在约 1.5 分钟后得 `UPDATE_TRIAL_FAILED`，仍是 0.6.92，第一次以后仍在 `pending_update`、只记在 `failed_releases`，第二次以后被拒绝；0.6.94 两次都在切换后约 2 分钟退回 0.6.92，第一次 `update_suspected`，第二次 `update_rejected`，状态页有“更新已回退”；再放入得 `update_discarded`、`UPDATE_BUSY`；伪造签名的 install 与安装脚本都得 `BINARY_SIGNATURE_INVALID`，前者零改动；恢复后是公开的 0.6.0，`verify` 通过。状态目录搬到 `~/.remotecc` 再回到原处，最后私钥只有一份，在 `~/EmployeeWorkspace/remotecc`。没有遇到网络变化 | 负责人开发机 `.realmac-evidence/`（不入库） mac-update-20270102T094851.694691Z |
| 一（再续）、自更新：正式版本之间（4.13） |  |  |  | 未做：第二个签名的正式版本公开以后做 |  |
| 二、1 被杀后重新可连 | 2026-12-07 | 27.2.1 | 6a28797 | 通过：0.284 s，新 pid，无 `ALREADY_RUNNING`、无 `.stage-*` 残留 | 负责人开发机 `.realmac-evidence/`（不入库） daemon-checks-* |
| 二、2 登录前握手 | 2026-12-08 |  |  | 不要求，未做（负责人 2026-12-08 决定：员工总是登录后才用 remotecc，登录后很快连上即可） |  |
| 二、3 lsof | 2026-12-07 | 27.2.1 | 6a28797 | 通过：只有 UDP，无 TCP、无 LISTEN；本地只有控制端点（lsof 显示其绑定时的 `run/.stage-…/remotecc.sock` 路径，`run/` 下无残留） | 负责人开发机 `.realmac-evidence/`（不入库） daemon-checks-* |
| 二、4 真实 up | 2026-12-07 | 27.2.1 | 6a28797 | 通过：恰好一个新 utun（设备地址 → 网关），只多一条 /32 主机路由，DNS 不变 | 负责人开发机 `.realmac-evidence/`（不入库） daemon-checks-*、up-evidence/ |

2026-12-07 的验收在负责人的日常 Mac 上做（不是隔离测试机），测试 Hub 是生产 OCI Hub 上新开的一个测试工作区，设备包由执行器用生产签名密钥签发；~/.ssh 事先备份，每项改动后立即恢复，回滚测试用 pf 锚点 `com.apple/remotecc-test` 挡住 Hub 端口，测完已清除。

2026-12-08 在同一台 Mac 上补做发布版安装与重装另一版本：用同一邮箱重新开的一个测试工作区，设备包由执行器用生产签名密钥签发；测完已卸载（守护进程、plist、安装目录、`~/EmployeeWorkspace`、`/usr/local/bin` 下的两个程序、`~/.ssh/config` 的托管段），测试员工已退役。

2026-12-16 在同一台 Mac 上做 3.4 与 3.6：生产 OCI Hub 上新开的两名测试员工，设备包由执行器用生产签名密钥签发，经网站「我的工作区」下载。Chrome 两次都只存下 `device-bundle.zip`，没有存 `device-bundle.sha256`（第二个下载被拦），`.sha256` 按开户输出记录的 bundle sha256 补写，与 zip 实际的 sha256 一致。测完脚本已卸载并删除安装目录与 `~/EmployeeWorkspace`，`~/.ssh/config` 与原文件逐字节相同；两名测试员工待退役。
