# remotecc client

English | [简体中文](README.zh-CN.md)

remotecc connects an employee's Mac to their RemoteCC workspace, a virtual machine (VM) of their own. It is installed once and then connects by itself whenever the Mac starts.

This guide is for the employee's AI assistant (Claude Code, Codex and the like): "you" is the assistant. **A command in a block is for the employee**, who runs it in their own terminal window, such as the Terminal app. A command in the text is for you unless it says otherwise, and none of those needs `sudo`.

## Rules

- **Mac only.** On Windows, WSL included, or on Linux, say that remotecc does not support it yet, and stop.
- **Never run `sudo`, and never ask for a password or pass one on.** The employee types the password of the Mac in their own terminal.
- **Keep secrets out of the chat:** the device bundle, private keys, verification codes and authorization links. What remotecc prints holds none of these and can be pasted.
- **Ask before you change anything else on the Mac,** such as `~/.ssh/config`, and keep a copy. If a fix needs `sudo`, write the command for the employee to run.

## Before you start

- The employee's account has to be an administrator of this Mac. If it is not, stop and tell the RemoteCC administrator, who is "the administrator" from here on.
- The employee downloads the device bundle, called 接入包 there, from "我的工作区" (My workspace, https://remotecc.net/me). It is one file, `remotecc-device-bundle.zip`, and stays in the Downloads folder. If there are older device bundles, ask the employee to delete them first. It does not have to be unpacked; if Safari has unpacked it into a folder, that works too.

## Set up in four steps

### 1. Have the employee run the install command

```sh
curl -fsSL https://github.com/blue126/remotecc-client/releases/latest/download/install.sh | sh
```

No `sudo` in front: it asks for the password when it needs it. It downloads remotecc, checks the download and installs it. After the download it can take about five minutes; let it finish. Then have the employee paste all of the output. It is in English.

### 2. Read the result code

The result code is in parentheses on the last line, as in `(result code INSTALLED)`.

- `INSTALLED`: go on with step 3.
- `INSTALLED_VERIFY_FAILED`: remotecc is installed, but the connection check failed. The code to deal with is the one in the line `Connection check`. The line `What to do` below it says what to do. If that gives something to try, try it, then have the employee run the install again. If it only warns and sends you to the administrator, or the install fails again, give the administrator the output and stop.
- `BUNDLE_NOT_FOUND`, `BUNDLE_AMBIGUOUS` or no result code at all; or `INSTALL_PATH_UNSAFE`, `STATE_PATH_UNSAFE` or `TUNNEL_CONFLICT` when the output does not name the directory or tunnel: see [When the install stops](#when-the-install-stops).
- Any other code: do what the line `Next step` says. If that is not clear, look the code up in the [table of result codes](docs/contracts/result-codes.md); do not guess. Where the table and this page differ, follow this page.

"Run the install again" means the install command used last: that of step 1, the one with the path of the device bundle, or the script you downloaded. After a failed update, read [Updates](#updates) first. "Another route" is chosen by the employee on the status screen, which `remotecc` opens, if their device has more than one.

### 3. Check the connection yourself

Run `remotecc verify --json`. It prints one line of JSON, and `code` should be `CONNECTION_VERIFIED`. For any other code, follow its next step in the [table](docs/contracts/result-codes.md), and check again before you go on. If it still fails, give the output to the administrator and stop.

### 4. Have the employee run remotecc

```sh
remotecc
```

You cannot run this one: it needs a terminal window with a person at it. It opens a status screen in Chinese, where Enter takes the employee into the VM.

The employee signs in to their personal Claude only inside the VM, never on the Mac. In the VM they run `workspace-login` first, and not `claude` before that. It opens Firefox in the VM and prints the address of the VM's remote desktop. The employee opens that address in the browser of the Mac and signs in to Claude in the Firefox they see there. Claude's authorization link itself must not be opened in a browser on the Mac. Step 4 of the [quick start](https://remotecc.net/docs/quick-start/) (in Chinese) shows it in detail.

## When the install stops

Once there is a result code, the program is on the Mac, so the commands below work. Read their result as in step 2.

### There is no result code

The install stopped before remotecc ran. Usually a line that starts with `error:` says why.

- The download failed, or there is only a line that starts with `curl:`: check that the Mac is online, then have the employee run step 1 once more. If it fails again, give the output to the administrator.
- `the download does not match its SHA-256`: stop. Do not try again and do not install it some other way; tell the administrator.
- Anything else: do what the output says. If that is not clear, give it to the administrator.

### The device bundle is not found, or there are several

For `BUNDLE_NOT_FOUND`, ask where the file is, or have the employee download it. If it is in Downloads after all, `--verbose` as in the [next section](#the-output-does-not-say-which-directory-or-tunnel-is-meant) shows why it was not found. For `BUNDLE_AMBIGUOUS`, the output lists the files it found in Downloads; agree with the employee on one, usually the one downloaded last. Then give the employee this command with the full path of that file or unpacked folder. Keep the quotes, and write `$HOME` and not `~`, which does not work inside them:

```sh
sudo remotecc install "$HOME/Downloads/remotecc-device-bundle (1).zip"
```

Do not add the path to the command of step 1.

### The output does not say which directory or tunnel is meant

Do not change permissions on a guess. This command installs again and prints the details. If the path of the device bundle was needed before, add it at the end, in quotes:

```sh
sudo remotecc install --verbose
```

The details are below the line `Detail`. If they do not settle it, give the output to the administrator.

## Read the script before it runs

If you or the employee would rather not run a script straight from the network, this takes the place of the command in step 1. Do not put together install steps of your own. Download the script with `curl -fsSL -o "$HOME/remotecc-install.sh" https://github.com/blue126/remotecc-client/releases/latest/download/install.sh`, read it, and tell the employee what it does. Then the employee runs it:

```sh
sh "$HOME/remotecc-install.sh"
```

## mosh (optional)

With mosh, the session in the VM survives a change of network and sleep. Without it, `remotecc` says that it is missing, and pressing Enter once more goes in with ssh.

Ask the employee before you install anything. If they agree, run `brew install mosh`. Without Homebrew, they first install that themselves, in their own terminal, as https://brew.sh describes.

## Updates

Give both commands below a time limit of at least 6 minutes.

1. **Look for an update.** Run `remotecc check-update --json`. It may download an update but does not install it. If `code` is `OK`, `pending_update` is the version that is ready to install, or `null` when there is nothing new.
   - `INVALID_ARGUMENT`: this version is too old to have the command. Tell the employee that the connection will drop for a moment, and if they agree, have them run step 1, once. Deal with its result as in step 2; after `INSTALLED`, look again. If the answer is still `INVALID_ARGUMENT`, they have the newest public version: say so and stop.
   - `UPDATE_BUSY`: run it again in a few minutes. If that does not help twice, tell the administrator.
   - Any other code: follow its next step in the [table](docs/contracts/result-codes.md).
2. **Ask first.** Tell the employee which version it is and that the connection drops, usually for a few seconds but for up to about 4 minutes. Only if they agree, run `remotecc apply-update --json`.
   - `OK`: the new version is about to start; whether it works is not known yet. Wait three minutes, then go on with 3.
   - `UPDATE_BUSY` with `update` being `null`: nothing was waiting to be installed. Go back to 1.
   - Any other `UPDATE_BUSY`, or the command timed out on your side: the update may still be running, so do not repeat the command. Wait 5 minutes, then go on with 3.
   - `UPDATE_TRIAL_FAILED`: the update failed, see below.
   - Any other code: follow its next step in the table.
3. **Check the result.** Run `remotecc status --json`.
   - `daemon_version` is the new version and `update_problem` is `null`: the update has worked.
   - `update_problem` is `UPDATE_ROLLED_BACK`: the update failed, see below.
   - `daemon_version` is still the old one, without a problem: look for the update again as in 1. If the same version is offered, it was not installed; ask, and try 2 once more, but not a third time: tell the administrator then. If `pending_update` is `null`, the update failed.
   - `code` is `DAEMON_NOT_RUNNING`: wait another minute and look again. If it stays, tell the administrator.

**If the update failed,** the employee still has the version from before. Tell both the employee and the administrator, with the result code if there is one. Do not have step 1 run again: it would install the version that has just failed. If something has to be installed before a fixed version is out, such as a new device bundle, use the command with the [path of the bundle](#the-device-bundle-is-not-found-or-there-are-several). `remotecc check-update --json` finds the fixed version once it is out. If it offers the same version again, the network may have been to blame: a little later, ask the employee and do 2 once more. After a second failure that version is not offered any more.

## Good to know

- remotecc has to stay on under System Settings → General → Login Items & Extensions. Turned off there, it no longer connects by itself.
- On a new Mac, go through the four steps again with the same device bundle. Only one computer can be connected at a time.
- If the device bundle is lost, the employee downloads it again from "我的工作区". If there is none, ask the administrator.
- Do not install with an older copy of remotecc: going back is not supported. If a new version causes trouble, tell the administrator and wait for a fixed one.
