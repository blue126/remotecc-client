package codes

import "slices"

//go:generate go run ../../tools/gencodes

// SchemaVersion is the version of the one-line JSON CLI output envelope.
// Adding a result code is a compatible change and does not bump it.
const SchemaVersion = 1

// Code is a stable, upper-snake-case result code. It names the result of a
// command only; state that a command reports travels in other fields.
type Code string

// Exit code categories. Every code belongs to exactly one category and all
// codes in a category share its exit code, so a new code only has to be
// filed under an existing category.
const (
	// ExitSuccess: the command completed.
	ExitSuccess = 0
	// ExitInternal: an unmapped internal error, a panic or a failed write
	// of the result line.
	ExitInternal = 1
	// ExitUsage: the command line or a control command was not accepted.
	ExitUsage = 2
	// ExitEnvironment: the environment, the privileges, a path or the
	// binary itself does not meet a precondition.
	ExitEnvironment = 3
	// ExitBundle: the device bundle is missing, ambiguous or failed
	// validation.
	ExitBundle = 4
	// ExitConflict: a conflict with an existing tunnel, route or instance,
	// or the daemon is busy.
	ExitConflict = 5
	// ExitIncomplete: the install did not fully succeed; it was rolled back
	// or finished with a failed step.
	ExitIncomplete = 6
	// ExitConnection: a daemon, tunnel, handshake, certificate, ssh or
	// route check failed.
	ExitConnection = 7
	// ExitUpdate: self-update download, validation, trial or rollback.
	ExitUpdate = 8
)

// Category describes one exit code category.
type Category struct {
	// Exit is the process exit code shared by every code in the category.
	Exit int
	// Name is the short category name.
	Name string
	// Meaning says what the category covers.
	Meaning string
}

var categories = []Category{
	{ExitSuccess, "成功", "命令已完成，可以继续下一步。"},
	{ExitInternal, "内部错误", "未预料的内部错误、程序崩溃，或结果无法写出。"},
	{ExitUsage, "用法或命令被拒", "命令行或控制命令不被接受，系统未做改动。退出码 2 而 stdout 不是终端、却没有 JSON 行时，是程序崩溃（Go 运行时也用 2），不是用法错误。"},
	{ExitEnvironment, "环境与权限", "运行环境、账号权限、路径安全或程序自身不满足前提条件。"},
	{ExitBundle, "设备包", "设备包找不到、不唯一，或校验、验签未通过。"},
	{ExitConflict, "冲突与忙", "与已有的隧道、路由或实例冲突，或守护进程正忙。"},
	{ExitIncomplete, "安装未完成或已回滚", "安装没有完整成功：已回滚，或已安装但有步骤未通过。"},
	{ExitConnection, "连接与验证", "守护进程、隧道、握手、证书、ssh 或线路检查未通过。"},
	{ExitUpdate, "更新", "自更新的下载、校验、试运行或回退。"},
}

// Result codes. Every constant must have an entry in the registry below and
// every registry entry must use a constant; the package tests enforce both.
// Codes marked [ASSUMPTION] were added by the epic plan and are not named in
// the PRD.
const (
	// OK means the command completed. Uninstall reports success with OK
	// for good, with the field stage "uninstalled" (Story 3.4 registers no
	// code of its own), and so do check-update and apply-update.
	OK Code = "OK"
	// Installed means install completed and the connection verified.
	Installed Code = "INSTALLED"
	// ConnectionVerified means every verify check passed.
	ConnectionVerified Code = "CONNECTION_VERIFIED"
	// RouteChanged means the selected route is recorded. The tunnel uses it,
	// or, while 加速 cannot be reached, 普通 for the time being.
	RouteChanged Code = "ROUTE_CHANGED"

	// InternalError is the fallback for unmapped internal errors, panics
	// and a failed write of the result line.
	InternalError Code = "INTERNAL_ERROR"

	// InvalidArgument means the command line could not be understood.
	InvalidArgument Code = "INVALID_ARGUMENT"
	// CommandRejected means the daemon refused a control command.
	// [ASSUMPTION]
	CommandRejected Code = "COMMAND_REJECTED"

	// NeedsAdmin means the command needs root/administrator rights.
	NeedsAdmin Code = "NEEDS_ADMIN"
	// NotAuthorized means the peer is not the registered employee.
	NotAuthorized Code = "NOT_AUTHORIZED"
	// RegisteredUserUnknown means the registered employee could not be
	// determined.
	RegisteredUserUnknown Code = "REGISTERED_USER_UNKNOWN"
	// UnsupportedEnvironment means install was run somewhere it cannot
	// work, such as inside WSL.
	UnsupportedEnvironment Code = "UNSUPPORTED_ENVIRONMENT"
	// SmartAppControlEnabled means Windows Smart App Control would block
	// the binary. [ASSUMPTION]
	SmartAppControlEnabled Code = "SMART_APP_CONTROL_ENABLED"
	// InstallPathUnsafe means the install directory or an ancestor is
	// writable by an unprivileged account.
	InstallPathUnsafe Code = "INSTALL_PATH_UNSAFE"
	// StatePathUnsafe means an employee state directory (this device's,
	// another device's or the legacy tunnel's), something in it or one of
	// its parents is not as required. It also comes after files were written
	// or the tunnel was installed, so its meaning does not say that nothing
	// changed (story 3.7).
	StatePathUnsafe Code = "STATE_PATH_UNSAFE"
	// InteractiveTerminalRequired means the operation needs an interactive
	// terminal.
	InteractiveTerminalRequired Code = "INTERACTIVE_TERMINAL_REQUIRED"
	// DevBuildRefused means a development build was not allowed to
	// install. [ASSUMPTION]
	DevBuildRefused Code = "DEV_BUILD_REFUSED"
	// BinarySignatureInvalid means the binary failed its own release
	// signature check.
	BinarySignatureInvalid Code = "BINARY_SIGNATURE_INVALID"
	// InstallDowngradeRejected means the binary is older than the highest
	// verified version seen on this machine. [ASSUMPTION]
	InstallDowngradeRejected Code = "INSTALL_DOWNGRADE_REJECTED"

	// BundleNotFound means no device bundle was found.
	BundleNotFound Code = "BUNDLE_NOT_FOUND"
	// BundleAmbiguous means more than one device bundle was found.
	BundleAmbiguous Code = "BUNDLE_AMBIGUOUS"
	// BundleInvalid means the bundle's file set, sizes or file types are
	// not acceptable.
	BundleInvalid Code = "BUNDLE_INVALID"
	// BundleSignatureInvalid means the bundle signature did not verify.
	BundleSignatureInvalid Code = "BUNDLE_SIGNATURE_INVALID"
	// BundleSuperseded means a newer bundle for the same device was already
	// seen on this machine.
	BundleSuperseded Code = "BUNDLE_SUPERSEDED"
	// ManifestInvalid means the bundle manifest failed schema or
	// cross-field validation.
	ManifestInvalid Code = "MANIFEST_INVALID"
	// ManifestUnsupported means the manifest schema version is not
	// supported.
	ManifestUnsupported Code = "MANIFEST_UNSUPPORTED"

	// TunnelConflict means an existing tunnel could not be confirmed to
	// belong to this device.
	TunnelConflict Code = "TUNNEL_CONFLICT"
	// RouteConflict means the workspace or device address is held by an
	// interface of unknown ownership.
	RouteConflict Code = "ROUTE_CONFLICT"
	// AlreadyRunning means another daemon instance is running.
	AlreadyRunning Code = "ALREADY_RUNNING"
	// ControlBusy means the daemon has too many control connections.
	// [ASSUMPTION]
	ControlBusy Code = "CONTROL_BUSY"
	// UpdateBusy means the update state machine cannot take the request
	// now: an update is in progress or there is none to apply.
	UpdateBusy Code = "UPDATE_BUSY"

	// InstallRolledBack means the switch-over failed and the previous
	// connection state was restored.
	InstallRolledBack Code = "INSTALL_ROLLED_BACK"
	// InstalledVerifyFailed means install completed but verify failed.
	InstalledVerifyFailed Code = "INSTALLED_VERIFY_FAILED"
	// SSHConfigUnsafe means ~/.ssh/config was not a regular file and was
	// left untouched; the rest of the install completed.
	SSHConfigUnsafe Code = "SSH_CONFIG_UNSAFE"
	// SSHConfigWriteFailed means writing ~/.ssh/config failed and the
	// original was kept; the rest of the install completed.
	SSHConfigWriteFailed Code = "SSH_CONFIG_WRITE_FAILED"

	// DaemonNotRunning means the daemon is unreachable or does not belong
	// to this device.
	DaemonNotRunning Code = "DAEMON_NOT_RUNNING"
	// TunnelDown means the daemon runs but the tunnel is not up.
	TunnelDown Code = "TUNNEL_DOWN"
	// NoRecentHandshake means there was no handshake in the last 180 s.
	NoRecentHandshake Code = "NO_RECENT_HANDSHAKE"
	// TLSPinFailed means the desktop certificate fingerprint differs from
	// the manifest.
	TLSPinFailed Code = "TLS_PIN_FAILED"
	// SSHHostKeyMismatch means the workspace host key differs from the
	// bundle.
	SSHHostKeyMismatch Code = "SSH_HOST_KEY_MISMATCH"
	// SSHConnectionFailed means ssh could not reach the workspace.
	SSHConnectionFailed Code = "SSH_CONNECTION_FAILED"
	// WorkspaceIDMismatch means the workspace hostname differs from the
	// manifest.
	WorkspaceIDMismatch Code = "WORKSPACE_ID_MISMATCH"
	// ProtocolMismatch means client and daemon speak incompatible control
	// protocol versions.
	ProtocolMismatch Code = "PROTOCOL_MISMATCH"
	// RouteApplyFailed means switching the route failed and the previous
	// route is still active.
	RouteApplyFailed Code = "ROUTE_APPLY_FAILED"

	// UpdateSignatureInvalid means the release manifest signature did not
	// verify.
	UpdateSignatureInvalid Code = "UPDATE_SIGNATURE_INVALID"
	// UpdateManifestInvalid means the release manifest is correctly signed
	// but its content does not follow the contract, or its schema version
	// is not supported.
	UpdateManifestInvalid Code = "UPDATE_MANIFEST_INVALID"
	// UpdateHashMismatch means the downloaded artifact does not match the
	// release manifest.
	UpdateHashMismatch Code = "UPDATE_HASH_MISMATCH"
	// UpdateManifestExpired means the release manifest has expired.
	UpdateManifestExpired Code = "UPDATE_MANIFEST_EXPIRED"
	// UpdateDowngradeRejected means the release manifest names a version
	// lower than the current or highest seen one.
	UpdateDowngradeRejected Code = "UPDATE_DOWNGRADE_REJECTED"
	// UpdateTooLarge means the program is larger than the release manifest
	// says; the download was stopped.
	UpdateTooLarge Code = "UPDATE_TOO_LARGE"
	// UpdateFetchFailed means the update could not be downloaded from the
	// release source, or its manifest or signature exceeds the size limit.
	UpdateFetchFailed Code = "UPDATE_FETCH_FAILED"
	// UpdateTrialFailed means the new version failed its trial run while the
	// running one could connect. It was not switched to. It can be tried once
	// more while status still shows it as waiting to be installed.
	UpdateTrialFailed Code = "UPDATE_TRIAL_FAILED"
	// UpdateRolledBack means the new version failed its self-check after
	// the switch and the previous version was restored. No command ends with
	// it: status shows it beside its own result.
	UpdateRolledBack Code = "UPDATE_ROLLED_BACK"
)

// Entry is everything published about one result code.
type Entry struct {
	// Code is the result code.
	Code Code
	// Label is the short label shown by the TUI.
	Label string
	// Meaning is a one-sentence plain-language explanation.
	Meaning string
	// NextStep says what to do next. It is not called "next" to keep it
	// apart from the control protocol's paging cursor.
	NextStep string
	// Exit is the process exit code, one of the Exit* categories.
	Exit int
	// CLI is the English text that the command line shows. Label, Meaning
	// and NextStep stay the Chinese text of the TUI and the website.
	CLI Text
}

// Text is the copy of one result code in one language.
type Text struct {
	// Label is the short label.
	Label string
	// Meaning is a one-sentence plain-language explanation.
	Meaning string
	// NextStep says what to do next.
	NextStep string
}

// registry is the single source of result codes (AD-9), ordered by exit
// code category. Text is shown to employees: it must not contain employee
// data, Hub addresses or credentials.
var registry = []Entry{
	{OK, "成功", "命令已完成。", "无需操作。", ExitSuccess, Text{"Done", "The command completed.", "Nothing to do."}},
	{Installed, "已安装", "客户端已安装，连接验证通过。", "运行 remotecc 进入工作区。", ExitSuccess, Text{"Installed", "remotecc is installed and the connection is verified.", "Run remotecc to enter the workspace."}},
	{ConnectionVerified, "连接正常", "守护进程、隧道、握手、证书指纹和 ssh 检查全部通过。", "无需操作，可以运行 remotecc 进入工作区。", ExitSuccess, Text{"Connection OK", "The daemon, tunnel, handshake, certificate fingerprint and ssh checks all passed.", "Nothing to do; run remotecc to enter the workspace."}},
	{RouteChanged, "线路已切换", "所选线路已保存；选“加速”而它暂时不通时，先走“普通”。已有会话不受影响。", "无需操作。", ExitSuccess, Text{"Route changed", "The selected route is saved; while the accelerated route cannot be reached, the direct route is used first. Open sessions are not affected.", "Nothing to do."}},

	{InternalError, "内部错误", "客户端遇到未预料的内部错误，命令没有完成。", "重新运行一次；仍然失败时把这个结果码和客户端版本交给管理员。", ExitInternal, Text{"Internal error", "The client hit an unexpected internal error; the command did not complete.", "Run it once more; if it still fails, give this result code and the client version to your administrator."}},

	{InvalidArgument, "参数错误", "命令行无法识别：子命令或参数不对。", "运行 remotecc help 查看用法，改正后重试。", ExitUsage, Text{"Invalid argument", "The command line was not understood: wrong subcommand or arguments.", "Run remotecc help for the usage, fix the command and try again."}},
	{CommandRejected, "命令被拒绝", "守护进程拒绝了这条命令：命令不在允许范围内、参数不合法，或该功能尚不可用。", "核对命令和参数后重试；线路名必须是当前设备包中的线路。", ExitUsage, Text{"Command rejected", "The daemon rejected the command: it is not allowed, its arguments are invalid, or the feature is not available yet.", "Check the command and its arguments and try again; a route name must be one of the current device bundle."}},

	{NeedsAdmin, "需要管理员权限", "这条命令需要管理员权限，当前没有提权，系统未做任何改动。", "以管理员权限重新运行同一条命令；命令输出中给出了可以直接复制的提权命令。", ExitEnvironment, Text{"Administrator rights needed", "This command needs administrator rights and was run without them; nothing was changed.", "Run the same command again with administrator rights; the output shows the command to copy."}},
	{NotAuthorized, "无权访问", "当前账号不是本设备的登记员工，守护进程拒绝了连接。", "改用安装 remotecc 时使用的那个账号运行。", ExitEnvironment, Text{"Not authorized", "This account is not the registered employee of this device; the daemon refused the connection.", "Run it as the account that remotecc was installed for."}},
	{RegisteredUserUnknown, "登记员工不明", "无法确定以哪个账号作为登记员工（例如直接以 root 登录后运行），系统未做任何改动。", "回到员工自己的账号提权运行安装，或用 --user <账号> 明确指定登记员工。", ExitEnvironment, Text{"Registered employee unknown", "The account to register as the employee cannot be determined (for example when run after logging in as root); nothing was changed.", "Run the install with sudo from the employee's own account, or name the employee with --user <account>."}},
	{UnsupportedEnvironment, "环境不支持", "当前环境不支持安装（例如在 WSL 内运行），系统未做任何改动。", "换到受支持的环境后重试；在 WSL 内时请改到 Windows 宿主系统中安装。", ExitEnvironment, Text{"Unsupported environment", "This environment is not supported (for example inside WSL); nothing was changed.", "Try again in a supported environment; inside WSL, install on the Windows host instead."}},
	{SmartAppControlEnabled, "智能应用控制已开启", "Windows 的智能应用控制处于开启状态，会阻止 remotecc 运行，系统未做任何改动。", "按命令输出中的步骤关闭智能应用控制，然后重新运行安装。", ExitEnvironment, Text{"Smart App Control is on", "Windows Smart App Control is on and would block remotecc; nothing was changed.", "Turn Smart App Control off as the output describes, then run the install again."}},
	{InstallPathUnsafe, "安装目录不安全", "安装目录或它的某一级上级目录可以被非管理员账号修改，系统未做任何改动。", "把命令输出中指出的目录改为只有管理员可写后重试；无法处理时联系管理员。", ExitEnvironment, Text{"Install directory unsafe", "The install directory or one of its parents can be changed by a non-administrator account; nothing was changed.", "Make the directory named in the output writable by administrators only and try again; if you cannot, contact your administrator."}},
	{StatePathUnsafe, "状态目录不安全", "某个员工状态目录（本设备、其他设备或旧隧道的）、它里面或它上级的某一项不符合要求（例如是符号链接、不属于登记员工、类型或权限不对），remotecc 没有改动它。", "把该路径恢复为登记员工自己拥有的普通目录，然后重新运行安装。", ExitEnvironment, Text{"State directory unsafe", "An employee state directory (this device's, another device's or the legacy tunnel's), something in it or one of its parents is not as required (for example a symbolic link, owned by another account, or of the wrong type or mode); remotecc did not change it.", "Make that path a plain directory owned by the registered employee again, then run the install again."}},
	{InteractiveTerminalRequired, "需要交互终端", "这个操作需要交互式终端，当前不是交互式终端，没有启动任何程序。", "请员工在自己的终端窗口里直接运行 remotecc。", ExitEnvironment, Text{"Interactive terminal needed", "This needs an interactive terminal and there is none; nothing was started.", "Run remotecc directly in your own terminal window."}},
	{DevBuildRefused, "拒绝开发构建", "当前程序是开发构建（版本 0.0.0-dev），默认不允许安装，系统未做任何改动。", "改用正式发布的版本安装；确实要安装开发构建时加上 --allow-dev-build。", ExitEnvironment, Text{"Development build refused", "This program is a development build (version 0.0.0-dev), which is not installed by default; nothing was changed.", "Install a released version instead; to install a development build anyway, add --allow-dev-build."}},
	{BinarySignatureInvalid, "程序签名无效", "当前 remotecc 程序没有通过发布签名验证，系统未做任何改动。", "重新运行 README 第 1 步的安装命令，它会重新下载程序；不要删除安装目录里的文件。仍然失败时把输出交给管理员。", ExitEnvironment, Text{"Program signature invalid", "This remotecc program did not pass the release signature check; nothing was changed.", "Run the install command of step 1 of the README again; it downloads the program anew. Do not delete anything in the install directory. If it fails again, give the output to your administrator."}},
	{InstallDowngradeRejected, "拒绝降级安装", "当前程序的版本低于本机已验证过的最高版本，系统未做任何改动。", "按 README 获取最新版本的 remotecc，然后重新运行安装。", ExitEnvironment, Text{"Downgrade refused", "This program is older than the newest version this computer has already verified; nothing was changed.", "Get the latest remotecc as the README describes, then run the install again."}},

	{BundleNotFound, "找不到设备包", "在默认下载位置没有找到设备包。", "先从个人页下载设备包，或把设备包的路径作为 install 的参数。", ExitBundle, Text{"Device bundle not found", "No device bundle was found in the default download location.", "Download the device bundle from your personal page first, or give its path to install."}},
	{BundleAmbiguous, "设备包不唯一", "在默认下载位置找到多个设备包，无法确定使用哪一个。", "从命令输出列出的候选中选定一个，把它的路径作为 install 的参数重新运行。", ExitBundle, Text{"More than one device bundle", "Several device bundles are in the default download location, and it is unclear which one to use.", "Pick one of the candidates listed in the output and run install again with its path."}},
	{BundleInvalid, "设备包无效", "设备包的文件集、大小或文件类型不符合要求，系统未做任何改动。", "重新下载设备包后重试；仍然失败时联系管理员重新签发。", ExitBundle, Text{"Device bundle invalid", "The files, sizes or file types of the device bundle are not as required; nothing was changed.", "Download the device bundle again and retry; if it still fails, ask your administrator to issue a new one."}},
	{BundleSignatureInvalid, "设备包签名无效", "设备包没有通过签名验证，可能已损坏或被改动，系统未做任何改动。", "不要使用这个设备包；从个人页重新下载，仍然失败时联系管理员。", ExitBundle, Text{"Device bundle signature invalid", "The device bundle did not pass the signature check and may be damaged or altered; nothing was changed.", "Do not use this device bundle; download it again from your personal page, and contact your administrator if it still fails."}},
	{BundleSuperseded, "设备包已被取代", "这个设备包的签发时间早于本机已见过的设备包，已被更新的设备包取代。", "改用最新签发的设备包；手头没有时联系管理员重新签发。", ExitBundle, Text{"Device bundle superseded", "This device bundle was issued before one this computer has already seen; a newer bundle replaces it.", "Use the latest device bundle; if you do not have it, ask your administrator to issue one."}},
	{ManifestInvalid, "设备包清单无效", "设备包清单没有通过格式或一致性校验，系统未做任何改动。", "联系管理员重新签发设备包。", ExitBundle, Text{"Device bundle manifest invalid", "The manifest of the device bundle failed the format or consistency checks; nothing was changed.", "Ask your administrator to issue a new device bundle."}},
	{ManifestUnsupported, "设备包版本不支持", "设备包清单的格式版本不受这个客户端支持（需要 v3）。", "联系管理员换发 v3 设备包。", ExitBundle, Text{"Device bundle version unsupported", "This client does not support the manifest format of the device bundle (v3 is needed).", "Ask your administrator for a v3 device bundle."}},

	{TunnelConflict, "旧隧道归属不明", "本机已有一条无法确认属于本设备的隧道，没有做任何改动。", "把命令输出交给管理员，确认并处理这条隧道后重试。", ExitConflict, Text{"Unknown existing tunnel", "This computer already has a tunnel that cannot be confirmed as this device's; nothing was changed.", "Give the output to your administrator to identify and deal with that tunnel, then try again."}},
	{RouteConflict, "路由冲突", "工作区地址或设备地址被另一个网络接口占用，remotecc 不会改动对方。", "断开占用该地址的其他 VPN 或隧道后重试；冲突消失后连接会自动恢复。", ExitConflict, Text{"Route conflict", "The workspace or device address is taken by another network interface; remotecc does not change it.", "Disconnect the other VPN or tunnel that uses the address and try again; the connection recovers once the conflict is gone."}},
	{AlreadyRunning, "已在运行", "这台设备上已有一个守护进程在运行，本次启动已退出。", "无需操作；不要手动启动第二个守护进程。", ExitConflict, Text{"Already running", "A daemon is already running on this device; this one exited.", "Nothing to do; do not start a second daemon by hand."}},
	{ControlBusy, "守护进程繁忙", "守护进程的控制连接数已达上限，本次连接被关闭。", "关闭多余的 remotecc 窗口，稍后重试。", ExitConflict, Text{"Daemon busy", "The daemon has reached its limit of control connections; this one was closed.", "Close extra remotecc windows and try again later."}},
	{UpdateBusy, "暂时无法更新", "更新正在进行中，或当前没有可以应用的更新。", "几分钟后查看状态；没有待安装的更新时先检查更新。", ExitConflict, Text{"Update not possible now", "An update is in progress, or there is no update to apply.", "Run remotecc status in a few minutes; with no pending update, check for updates first."}},

	{InstallRolledBack, "安装已回滚", "切换到新隧道时失败，安装已撤销，连接恢复到安装之前的状态。", "原有连接可以继续使用；重新运行安装，再次失败时把命令输出交给管理员。", ExitIncomplete, Text{"Install rolled back", "Switching to the new tunnel failed; the install was undone and the connection is as it was before.", "The previous connection still works; run the install again, and if it fails again give the output to your administrator."}},
	{InstalledVerifyFailed, "已安装，验证未通过", "客户端已安装，但连接验证没有通过；输出中另有 verify 的结果码。", "按输出中 verify 结果码的下一步处理，然后重新运行安装。", ExitIncomplete, Text{"Installed, verification failed", "remotecc is installed, but the connection check failed; the output also shows the result code of verify.", "Follow the next step of that verify result code, then run the install again."}},
	{SSHConfigUnsafe, "未改动 ssh 配置", "~/.ssh/config 是符号链接、硬链接或特殊文件，remotecc 没有改动 ~/.ssh，其余安装步骤已完成。", "把 ~/.ssh/config 换成普通文件，然后重新运行安装。", ExitIncomplete, Text{"ssh config left alone", "~/.ssh/config is a symbolic link, hard link or special file; remotecc left ~/.ssh alone and finished the other install steps.", "Replace ~/.ssh/config with a plain file, then run the install again."}},
	{SSHConfigWriteFailed, "ssh 配置写入失败", "写入 ~/.ssh/config 失败，原文件保持不变，其余安装步骤已完成。", "检查 ~/.ssh 的权限和磁盘空间，然后重新运行安装。", ExitIncomplete, Text{"ssh config not written", "Writing ~/.ssh/config failed and the original was kept; the other install steps finished.", "Check the permissions of ~/.ssh and the free disk space, then run the install again."}},

	{DaemonNotRunning, "守护进程未运行", "连不上本机的 remotecc 守护进程，或它不属于本设备。", "在系统的后台项目或服务设置中重新启用 remotecc；无效时重新运行安装。", ExitConnection, Text{"Daemon not running", "The remotecc daemon on this computer cannot be reached, or it does not belong to this device.", "Turn remotecc on again in the system's background items or service settings; if that does not help, run the install again."}},
	{TunnelDown, "隧道未建立", "守护进程在运行，但隧道没有建立。", "检查本机网络是否正常，然后运行 remotecc 重新连接。", ExitConnection, Text{"Tunnel down", "The daemon is running, but the tunnel is not up.", "Check that this computer's network works, then run remotecc to reconnect."}},
	{NoRecentHandshake, "握手超时", "隧道已建立，但最近 180 秒内没有握手成功。", "检查本机能否上网，换一条线路或换一个网络后重试；持续出现时联系管理员。", ExitConnection, Text{"No recent handshake", "The tunnel is up, but no handshake succeeded in the last 180 seconds.", "Check that this computer can reach the internet, then try another route or network; if it persists, contact your administrator."}},
	{TLSPinFailed, "证书指纹不符", "远程桌面地址的证书指纹与设备包中的不一致，连接可能被劫持。", "不要打开该地址，不要在浏览器里继续访问；联系管理员。", ExitConnection, Text{"Certificate fingerprint mismatch", "The certificate fingerprint of the remote desktop address differs from the device bundle's; the connection may be intercepted.", "Do not open that address or continue in the browser; contact your administrator."}},
	{SSHHostKeyMismatch, "主机密钥不符", "工作区的 ssh 主机密钥与设备包中的不一致。", "不要继续连接，不要手动接受新的主机密钥；联系管理员。", ExitConnection, Text{"Host key mismatch", "The ssh host key of the workspace differs from the device bundle's.", "Do not connect and do not accept a new host key by hand; contact your administrator."}},
	{SSHConnectionFailed, "ssh 连接失败", "隧道正常，但 ssh 没有连上工作区。", "稍后重试；仍然失败时联系管理员确认工作区是否在运行。", ExitConnection, Text{"ssh connection failed", "The tunnel works, but ssh could not connect to the workspace.", "Try again later; if it still fails, ask your administrator whether the workspace is running."}},
	{WorkspaceIDMismatch, "工作区不符", "连上的工作区主机名与设备包中的不一致。", "不要在这个工作区里操作；联系管理员。", ExitConnection, Text{"Wrong workspace", "The host name of the workspace reached differs from the device bundle's.", "Do not work in this workspace; contact your administrator."}},
	{ProtocolMismatch, "协议版本不符", "命令行程序与守护进程的控制协议版本不兼容，通常是两者版本不一致。", "重新运行安装，让两者版本一致后重试。", ExitConnection, Text{"Protocol version mismatch", "The command line program and the daemon speak incompatible control protocol versions, usually because their versions differ.", "Run the install again so that both have the same version, then retry."}},
	{RouteApplyFailed, "线路切换失败", "切换线路失败，仍在使用原来的线路。", "稍后重试，或改选另一条线路。", ExitConnection, Text{"Route change failed", "Changing the route failed; the previous route is still in use.", "Try again later, or choose another route."}},

	{UpdateSignatureInvalid, "更新签名无效", "更新的发布清单没有通过签名验证，已丢弃，当前版本不受影响。", "无需操作，下次检查更新时会重试；反复出现时告知管理员。", ExitUpdate, Text{"Update signature invalid", "The release manifest of the update failed the signature check and was discarded; the current version is not affected.", "Nothing to do; the next update check retries. Tell your administrator if it keeps happening."}},
	{UpdateManifestInvalid, "更新清单无效", "更新的发布清单签名正确，但内容不符合约定，或格式比当前版本支持的更新，已丢弃，当前版本不受影响。", "告知管理员；可能需要重新安装最新版。", ExitUpdate, Text{"Update manifest invalid", "The release manifest of the update is signed correctly, but its content is not as agreed or its format is newer than this version supports; it was discarded, and the current version is not affected.", "Tell your administrator; the latest version may have to be installed again."}},
	{UpdateHashMismatch, "更新文件校验失败", "下载的更新文件与发布清单中的哈希不一致，已丢弃，当前版本不受影响。", "无需操作，下次检查更新时会重试；反复出现时告知管理员。", ExitUpdate, Text{"Update file check failed", "The downloaded update does not match the hash in the release manifest and was discarded; the current version is not affected.", "Nothing to do; the next update check retries. Tell your administrator if it keeps happening."}},
	{UpdateManifestExpired, "更新清单已过期", "更新的发布清单已过有效期，已丢弃，当前版本不受影响。", "检查本机的日期和时间是否正确，然后重新检查更新。", ExitUpdate, Text{"Update manifest expired", "The release manifest of the update has expired and was discarded; the current version is not affected.", "Check this computer's date and time, then check for updates again."}},
	{UpdateDowngradeRejected, "拒绝降级更新", "发布清单中的版本低于当前版本或本机已见过的最高版本，已拒绝，当前版本不受影响。", "无需操作；反复出现时告知管理员。", ExitUpdate, Text{"Update downgrade refused", "The version in the release manifest is older than the current one or the newest this computer has seen; it was refused, and the current version is not affected.", "Nothing to do; tell your administrator if it keeps happening."}},
	{UpdateTooLarge, "更新文件过大", "更新文件超过大小上限，下载已中止，当前版本不受影响。", "无需操作；反复出现时告知管理员。", ExitUpdate, Text{"Update too large", "The update file exceeds the size limit; the download stopped, and the current version is not affected.", "Nothing to do; tell your administrator if it keeps happening."}},
	{UpdateFetchFailed, "更新下载失败", "无法从发布源下载更新，当前版本不受影响。", "检查网络后重新检查更新；反复出现时告知管理员。", ExitUpdate, Text{"Update download failed", "The update could not be downloaded from the release source; the current version is not affected.", "Check the network and check for updates again; tell your administrator if it keeps happening."}},
	{UpdateTrialFailed, "更新试运行失败", "新版本试运行没有通过，没有切换，仍在使用当前版本。", "还提示安装它时，可以稍后再试一次；需要时把结果码告知管理员。", ExitUpdate, Text{"Update trial failed", "The new version failed its trial run and was not switched to; the current version stays in use.", "If this version is still offered, you can try once more later. Give the result code to your administrator if needed."}},
	{UpdateRolledBack, "更新已回退", "新版本启动后自检没有通过，已自动换回上一版本。", "无需操作，连接会自动恢复。", ExitUpdate, Text{"Update rolled back", "The new version failed its self-check after starting and the previous version was restored.", "Nothing to do; the connection recovers by itself."}},
}

// index maps a code to its position in registry.
var index = func() map[Code]int {
	m := make(map[Code]int, len(registry))
	for i, e := range registry {
		m[e.Code] = i
	}
	return m
}()

// All returns every registered entry in registry order. The caller owns
// the returned slice.
func All() []Entry {
	return slices.Clone(registry)
}

// Categories returns the exit code categories in ascending exit code order.
// The caller owns the returned slice.
func Categories() []Category {
	return slices.Clone(categories)
}

// Lookup returns the registry entry for c and whether c is registered.
func Lookup(c Code) (Entry, bool) {
	i, ok := index[c]
	if !ok {
		return Entry{}, false
	}
	return registry[i], true
}

// ExitCode returns the process exit code for c. An unregistered code is
// reported as InternalError.
func (c Code) ExitCode() int {
	if e, ok := Lookup(c); ok {
		return e.Exit
	}
	return ExitInternal
}

// Success reports whether c is a registered code that means the command
// succeeded. Codes for partially completed work are not successes.
func (c Code) Success() bool {
	e, ok := Lookup(c)
	return ok && e.Exit == ExitSuccess
}
