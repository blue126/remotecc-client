# remotecc client

English | [简体中文](README.zh-CN.md)

remotecc connects your computer to your RemoteCC workspace: install it once with the device bundle your administrator issued, and from then on it connects to your own VM every time the computer starts.

This guide is written for the employee's AI assistant (Claude Code, Codex and the like). The assistant follows it; the employee only types the computer's administrator password when asked.

Only macOS is supported for now (Apple silicon and Intel).

## Before you start

- The employee has downloaded the device bundle (step 1 on the page, where it is called 接入包) from "我的工作区" (My workspace, https://remotecc.net/me): one file, `remotecc-device-bundle.zip`, usually in `~/Downloads`. Leave it as it is; if Safari has unpacked it into a `remotecc-device-bundle` folder, that works too.
- The employee's account is an administrator of this Mac (can use `sudo`).
- Do not let the employee send the device bundle, private keys, verification codes or authorization links to anyone, and do not paste them into a chat.

## 1. Install or update

```sh
curl -fsSL https://github.com/blue126/remotecc-client/releases/latest/download/install.sh | sh -s -- --json
```

The same command installs remotecc and later updates it. An employee who runs it without an assistant uses the form in step 2 of "我的工作区": it ends in `| sh`, without `-s -- --json`, does the same and prints its result for people. It downloads the program for the Mac's chip from [GitHub Releases](https://github.com/blue126/remotecc-client/releases/latest), checks its SHA-256, puts it in `/usr/local/bin` together with its signed release manifest, and runs `sudo remotecc install`, which checks the program against that manifest before it changes anything. Do not put `sudo` in front: it asks for the administrator password when it needs it. If the download fails or does not match, it stops before anything is changed, and you stop too. An update restarts the background service of remotecc, so the tunnel drops for a moment.

It looks for the device bundle in `~/Downloads`: `remotecc-device-bundle.zip`, the `remotecc-device-bundle` folder Safari unpacks it into, or a `device-bundle.zip` with its `device-bundle.sha256` beside it. An update needs to find it too. If the bundle is elsewhere, give its path (or that of the unpacked folder) after `--json`.

Install registers the system service, brings up the tunnel, waits up to two minutes for the first handshake and then checks the connection, which can take up to three more minutes. Ctrl-C does not interrupt it.

A result of `INSTALLED` means it is done. Install adds a block managed by remotecc at the top of `~/.ssh/config`; the existing content is left as it was.

## 2. Check and use

```sh
remotecc verify --json   # checks the daemon, tunnel, handshake, certificate pin and ssh; CONNECTION_VERIFIED when it passes
remotecc status --json   # tunnel state, latest handshake, remote desktop address
remotecc                 # status screen (connect, disconnect, turn acceleration on or off with s, open the workspace desktop in the browser with o; the automatic update check does not install anything: update by running the command of step 1 again); Enter enters the workspace (run it in the employee's own terminal window)
```

Entering the workspace uses mosh, which keeps the session through network changes and sleep. Install does not install it: `brew install mosh`. Without mosh, `remotecc` says so and offers ssh instead: press Enter to use ssh, or type `q` and press Enter to quit.

`mosh <employee ID>-vm` or `ssh <employee ID>-vm` also log in.

Sign in to personal Claude only inside the VM: run `workspace-login` in the VM; it opens the authorization page in the VM's Firefox and prints the address of the VM's remote desktop. 打开工作区桌面 (key o) on the status screen opens the same desktop after checking the certificate, and starts the desktop first if it is not running; that key alone does not start the sign-in. Do not sign in to personal Claude on the employee's own computer, and do not open Claude's authorization links in a local browser.

## For the assistant: reading results

- With `--json`, standard output is exactly one line of JSON: `code` is the result code, the other fields hold no secrets; the format is in [cli-output.schema.json](docs/contracts/cli-output.schema.json). Without it, the output is written for people: do not parse it.
- Exit code 0 means success; other exit codes tell the category apart. Every result code, its meaning, next step and exit code is in [result-codes.md](docs/contracts/result-codes.md).
- Add `--verbose` for the details of a reason; the full install record is in `/Library/Application Support/remotecc/logs/install.log` (readable by root).

Common result codes:

| Result code | What to do |
| --- | --- |
| `NEEDS_ADMIN` | Run the same command again with `sudo`. |
| `BUNDLE_NOT_FOUND` | Have the employee download the device bundle from "我的工作区" (My workspace), or give its path after install. |
| `BUNDLE_AMBIGUOUS` | `~/Downloads` holds several device bundles: pick one of those the output lists and give its path after install. |
| `BUNDLE_SIGNATURE_INVALID` | The device bundle is damaged or was changed: do not use it, download it again; if it still fails, contact the administrator. |
| `BINARY_SIGNATURE_INVALID` | The program does not match its signed release manifest, or the manifest or its signature is missing; nothing was changed. Run the command of step 1 again, which downloads all of them. Do not delete anything in the install directory (`/Library/Application Support/remotecc`). If it still fails, give the output to the administrator. |
| `INSTALL_ROLLED_BACK` | No connection to the Hub within two minutes; install was undone and the connection is as it was before: check the network and install again; if it still fails, give the output to the administrator. |
| `INSTALLED_VERIFY_FAILED` | Installed, but the check failed: handle the `verify` result code in the output, then install again. |
| `SSH_CONFIG_UNSAFE` | `~/.ssh/config` is a link or a special file and remotecc left it alone: make it a regular file and install again. |
| `NO_RECENT_HANDSHAKE` | The tunnel is up but the Hub does not answer: check internet access, try another network; if it persists, contact the administrator. |
| `TLS_PIN_FAILED` | The remote desktop certificate is wrong and the connection may be intercepted: do not open that address; contact the administrator. |

## Download and place the program by hand

For when you do not want to run a script from the network: this takes the place of the command above; run `sudo remotecc install --json` after it. Run it as one command and do not split it: the later lines need the variable and the directory the earlier ones set.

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

The check line must print `OK`; if it does not, the command stops before anything is placed, and you stop too. Keep the three files in one directory: install refuses a program without its release manifest and signature beside it (`BINARY_SIGNATURE_INVALID`).

## Notes

- Do not turn remotecc off under System Settings → General → Login Items & Extensions (background items); once it is off, the tunnel no longer starts by itself.
- On a new computer, install again there with the same device bundle. Only one computer can be online at a time.
- Going back to an older version is not supported: an older copy of the program, if it is newer than 0.4.2, hands over to the installed version, `sudo remotecc install` included. A copy of 0.4.2 or earlier does not hand over and can put the old version back, so do not install with it. If a new version has a problem, tell the administrator and wait for the version that fixes it.
- When `remotecc status` shows `UPDATE_ROLLED_BACK`, an automatic update failed and the previous version is running again. Install a new device bundle with `sudo remotecc install --json` then, not with the command of step 1, which would install the version that failed.
- If the device bundle is lost, have the employee download it again from "我的工作区" (My workspace); if there is none to download there, contact the administrator.
