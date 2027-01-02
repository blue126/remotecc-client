# Release manifest contract

What a release of the remotecc client consists of, and how the client decides whether to trust one. The machine-readable definition of the manifest is [release-v1.schema.json](release-v1.schema.json), generated from the Go types and constraint table of `internal/core/update`; the signature format is in [signing.md](signing.md); the sample below is also a test vector in [testdata/release-v1](testdata/release-v1/README.md).

Releases up to 0.5.1 have neither a manifest nor a signature. Every later one is made as described under [Publishing](#publishing).

## Assets

A release `X.Y.Z` is the GitHub release with the tag `vX.Y.Z` of the public repository. An asset is downloaded from

- `https://github.com/blue126/remotecc-client/releases/download/vX.Y.Z/<asset>` for one version, or
- `https://github.com/blue126/remotecc-client/releases/latest/download/<asset>` for the newest.

GitHub answers both with redirects, the last one to another host. The client follows a redirect only over HTTPS, to port 443, without a user name, and to `github.com` or a subdomain of `githubusercontent.com`; it follows five at most. Any other redirect ends the download, and the client does not connect to where it leads. What the redirects lead to is trusted no more than any other source: the signature and the digest decide.

The client takes the manifest and its signature from `latest`, and the program from the version that the manifest names. How much it reads is limited:

| Asset | Limit | Beyond it |
| --- | --- | --- |
| `remotecc-release.json` | 64 KiB (65536 bytes) | `UPDATE_FETCH_FAILED` |
| `remotecc-release.json.minisig` | 4 KiB (4096 bytes) | `UPDATE_FETCH_FAILED` |
| The program | `size` in the signed manifest; there is no other limit | `UPDATE_TOO_LARGE` |

A program that has another size or digest than the manifest says is `UPDATE_HASH_MISMATCH`. Every other failure of a download, including a status other than 200, is `UPDATE_FETCH_FAILED`.

| Asset | Content |
| --- | --- |
| `remotecc_<os>_<arch>` | The program for one platform, with `.exe` appended on Windows. `<os>` and `<arch>` are Go's names (`darwin`, `arm64`) |
| `SHA256SUMS` | sha256 of the macOS programs, in the format of `shasum -a 256`. Not signed |
| `install.sh` | The install script of this version, which carries its version and the sums of the macOS programs. It places the program, the manifest and the signature, see [Install](#install). Not signed |
| `remotecc-release.json` | The release manifest, see below |
| `remotecc-release.json.minisig` | The signature of the raw bytes of `remotecc-release.json` |

The manifest and its signature are additions: the names and the purpose of the other assets, and the install command, stay as they are. The manifest lists programs only; it does not cover `SHA256SUMS` and `install.sh`.

## remotecc-release.json

A single UTF-8 encoded JSON object. Key names are case-sensitive, and no object may have duplicate keys. Every field below is required and none may be `null`. Unknown fields are ignored, at every level. Integers are written as integer text: `1.0` and `1e0` are invalid.

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | integer | Fixed at 1 |
| `version` | string | `X.Y.Z`: three numbers without leading zeros, each below 2^64. No `v` prefix, pre-release or build metadata, because it is used as a directory name |
| `issued_at` | string | Time at which the manifest was made, before it is signed, `YYYY-MM-DDTHH:MM:SSZ`: UTC, whole seconds, a real date and time |
| `expires_at` | string | Last moment at which the manifest is accepted, in the same form; later than `issued_at` |
| `artifacts` | array | The programs, at least one; no two with the same `os` and `arch` |

Each item of `artifacts`:

| Field | Type | Rule |
| --- | --- | --- |
| `os` | string | `^[a-z0-9]+$`, the `<os>` of the asset name |
| `arch` | string | `^[a-z0-9]+$`, the `<arch>` of the asset name |
| `sha256` | string | sha256 of the raw bytes of the program, 64 lower-case hex digits |
| `size` | integer | Size of the program in bytes, more than 0 |

- `os` and `arch` are not a fixed list, so that a client can read the manifest of a release with platforms it does not know.
- The asset name is not in the manifest; it follows from `os` and `arch`.
- The manifest lists only programs that are uploaded in the same release.
- `expires_at` is 180 days after `issued_at` unless there is a reason for another time.

## Signature

`remotecc-release.json.minisig` is a signature file as in [signing.md](signing.md) over the raw bytes of `remotecc-release.json`, made with the owner's release key. That is an Ed25519 key: with minisign 2, create it with `minisign -G -E`, since the default key type is another one that the client refuses. The public key is a constant in the client. No command, state file, setting or build option changes it, and it has nothing to do with the device bundle keys.

## Order of validation

The first check that fails decides the result code; later ones do not run.

| Step | Check | Result code |
| --- | --- | --- |
| 1 | Signature: the signature file is well-formed and made by the built-in release key over these bytes | `UPDATE_SIGNATURE_INVALID` |
| 2 | Content: the rules above; a higher `schema_version` fails here | `UPDATE_MANIFEST_INVALID` |
| 3 | Expiry: the current time is not later than `expires_at` (that very moment still passes) | `UPDATE_MANIFEST_EXPIRED` |
| 4 | Downgrade: `version` is not lower than the running version, nor than the highest version recorded on this computer, if there is one | `UPDATE_DOWNGRADE_REJECTED` |

A manifest that passes steps 1 to 3 raises the highest version recorded on this computer to its `version`, if that is higher, even when step 4 refuses it. An update that was downloaded and is lower than the new highest version is removed.

The same version is not a downgrade. Nothing is downloaded for it, nor for a version that has no program for this platform or that was rejected on this computer; the result is `OK`. When the running version or the recorded highest one cannot be read as a version, step 4 cannot be decided and the update is refused with `INTERNAL_ERROR`.

The bytes that were verified in step 1 are the bytes that are parsed in step 2.

## Install

`remotecc install` copies the running program into the install directory, for root to run. Before it changes anything, a release build checks itself against the manifest and the signature that lie beside it, in the same directory and under the names of the assets. It reads each of the three files once, writes only the bytes that it checked, and writes all three into `versions/<version>/`, so that install can be run from there too. `install.sh` puts them in `/usr/local/bin`: it downloads all three before its first `sudo`, and places the program last.

The checks, in this order:

1. The manifest and the signature are there, are regular files (a symbolic link is not followed) and are within the limits under [Assets](#assets).
2. Signature and content, as steps 1 and 2 above.
3. `version` is exactly the version built into the program, so that an older program with its own manifest cannot take its place.
4. The manifest has the platform of the program.
5. The program is a regular file with the size and the digest of the manifest. No more than that size is read.

Every failure is `BINARY_SIGNATURE_INVALID`, and nothing has changed. No argument, environment variable or place of the program skips a check. Once the program has started, it does not matter who may write in its directory.

What differs from an automatic update:

- **Expiry does not count.** A new computer may install a version whose manifest has expired; the next automatic update replaces it.
- **Downgrade:** a version lower than the highest one recorded on this computer is `INSTALL_DOWNGRADE_REJECTED`, except the very version that `current` points at. After an update that was undone, that is the one that works, and a new device bundle is installed with it. The recorded version stays as it is then; otherwise install raises it to its own version.

A development build (`0.0.0-dev`) has no manifest. It installs only with `--allow-dev-build`, which means nothing to any other build, and records no version.

**What this does not protect from.** The program checks itself. That finds files that are damaged or do not belong together, a program that was swapped after its start, and an older signed release in the place of this one. A program that was replaced as a whole checks nothing: whoever can write in its directory can replace it before `sudo` starts it. And a first install, and an update by hand, depend on GitHub and HTTPS: `install.sh` is not signed, and its SHA-256 finds only a damaged download. An automatic update does not depend on them, because the installed version checks the new one.

## Trial run

Before a version replaces the running one, the daemon has it connect once. The two are different versions, so every later version must keep to this section, on both sides.

**What the daemon does.** It checks the downloaded files again as in the table above, takes its own tunnel down, and starts the new program from `staged/` as root, with the single argument `__trial` and an empty environment. After 120 seconds it kills the program. Once the program has ended, it connects again as the employee has chosen. If the trial run passed, it then [switches](#switch-and-return) to the new version.

**What the new version does.** With `__trial` as its first argument, the program:

- uses the state files of the running version, and connects by the same code as its daemon. It only reads the install directory, takes no instance lock, opens no control endpoint and writes no log;
- waits at most 90 seconds for a handshake, and goes on after failed attempts;
- takes its tunnel down before it reports;
- looks every second whether its parent has become process 1. If so, the daemon is gone: it takes the tunnel down and exits.

**The report** is one line of JSON on the standard output, which holds nothing else:

<!-- sample:trial -->
```json
{"trial":1,"version":"1.3.0","code":"OK"}
```

| Field | Type | Rule |
| --- | --- | --- |
| `trial` | integer | Version of this format, fixed at 1 |
| `version` | string | Version of the program that reports |
| `code` | string | A [result code](result-codes.md): `OK` after a handshake, once the tunnel is down again; otherwise why not, such as `NO_RECENT_HANDSHAKE`, `TUNNEL_DOWN`, `ROUTE_CONFLICT` or `INSTALL_PATH_UNSAFE` |

Unknown fields are ignored. The exit code is that of the result code, 0 for `OK` alone. A new version may report only codes that the older one knows; any other counts as no report.

**The verdict.** The trial run passed when the report says `OK`, its `version` is that of the manifest, and the exit code is 0. The daemon then switches to the new version, and the result is `OK` once `current` points at it. When the switch fails, the result is `INTERNAL_ERROR`, the running version stays and the update is kept. Otherwise:

| What happened | Result code | The update |
| --- | --- | --- |
| The trial run failed by the fault of the program (a crash, no valid report, another version, `OK` with an exit code other than 0, `INTERNAL_ERROR`), and then the running version completes a handshake within 120 seconds; none of the rows below the next one applies | `UPDATE_TRIAL_FAILED` | Removed, and rejected on this computer for good |
| The same, but the new version only did not connect: it reports any other code, or 120 seconds are over | `UPDATE_TRIAL_FAILED` | The first time kept, and the [failure recorded](#two-failures). The second time removed, and rejected on this computer for good |
| It failed, and the running version does not complete a handshake either | `NO_RECENT_HANDSHAKE`, `TUNNEL_DOWN` or `ROUTE_CONFLICT` | Kept |
| The employee is disconnected when it has failed, or disconnects before the verdict | `TUNNEL_DOWN` | Kept |
| It failed, and from the start of the trial run until 6 seconds after the handshake of the running version the network changed, the computer woke, or the employee selected a route, even the same one | `NO_RECENT_HANDSHAKE` | Kept |
| The new version reports `ROUTE_CONFLICT` or `INSTALL_PATH_UNSAFE` | The code that it reports | Kept |
| The program could not be started, or the running version could not take its tunnel down | `INTERNAL_ERROR` | Kept |
| The failure or the rejection could not be recorded | `INTERNAL_ERROR` | Removed; it may be downloaded again |

### Two failures

A version that did not connect although the previous one could may have met an outage of the Hub, or of the way to it, which ended in between: the computer does not get to know of one. So the first such failure of a version, in its trial run or its [self-check](#switch-and-return), only goes into the optional member `failed_releases` of `antirollback.json` (see [antirollback-v1.schema.json](antirollback-v1.schema.json)). The version is offered again, and is installed only when the employee confirms once more. With the second failure, of either kind, the version is rejected on this computer for good. An entry stays after an update that worked, which does no harm: it says something about that version alone.

## Switch and return

After a trial run that passed, the new version takes the place of the running one, and gives it back when it cannot connect. Both versions take part again, so this section binds later versions too. Between them is one record, the optional member `update_switch` of `state.json` (see [state-v1.schema.json](state-v1.schema.json)):

<!-- sample:switch -->
```json
{"phase":"trying","from":"1.2.3","to":"1.3.0","starts":0}
```

`from` is the previous version and `to` the new one. `phase` is `trying` until the new version has passed its self-check, and `returned` once it has given way. The record is always written before `current` changes, so that it and the version that starts say what comes next. A version treats a record that it does not understand as none. Install removes the record before it changes `current`.

**The switch.** The running version, in this order:

1. checks that `current` points at itself, and the program in `staged/` once more against the manifest;
2. writes the manifest, its signature and the program to `versions/<version>/`, which [install](#install) needs when it is run from there;
3. writes the record with `trying`;
4. points `current` at the new version, by one rename;
5. clears `staged/`;
6. answers `OK`, and about 1 second later takes its tunnel down, releases the instance lock and has the service manager start it again.

When one of the steps 1 to 4 fails, it removes the record and goes on. When the rename reports an error but `current` points at the new version, it has not failed.

**At its start,** a version checks the install directory, opens the log, takes the instance lock and reads the state file. A new version that fails there has not counted its start, and is not returned from. Then it looks at the record, before anything else, and does what the table says. Unless it returns, it also removes the temporary files that an interrupted write has left: `.<name>.tmp-<16 hex digits>` in the program root, the data root and `versions/<version>/`.

| Running version | Record | What it does |
| --- | --- | --- |
| `to` | `trying`, 1st to 3rd start | Adds 1 to `starts`, connects, and checks itself |
| `to` | `trying`, 4th start | Adds 1 to `starts`, and returns at once, before it connects |
| `to` | `returned` | Goes on with the return, which was interrupted |
| `from` | `trying` | `current` did not change, or `returned` could not be recorded: removes the record |
| `from` | `returned` | Connects. Judges the new version, unless `upset` or `judged` is true |
| another | any | Removes the record |

**The self-check** passes with a handshake within 120 seconds of the start, over any route. Then the record goes, and `versions/` keeps the running version and `from` alone. When the employee disconnects before, the new version stays too, and the record goes. When the daemon ends, the next start begins anew. If it was asked to end, as by a reboot, it takes the 1 that it added to `starts` back before it releases the lock; a crash or a kill counts.

**The return.** Without a handshake in time, whatever the reason, the new version waits 6 seconds more for a change of the network that is reported late. If there is a handshake by then, the self-check has passed after all. Otherwise it writes `returned` to the record, with `"upset":true` if from its start the network changed, the computer woke or the employee selected a route, or if the self-check ended with `ROUTE_CONFLICT`: another interface that holds the addresses is not the fault of the new version; points `current` at `from`; and restarts. When the record cannot be written, it returns all the same. When `current` cannot be changed, or the program of `from` is not there, it removes the record, stays and goes on connecting.

**The judgement.** The previous version, running again, writes `"judged":true` to the record before it waits, so that it judges once. The new version has failed when the previous one completes a handshake within 120 seconds of its start and nothing has changed, as above, until 6 seconds after that. It is rejected on this computer for good if that was its [second failure](#two-failures), or if `starts` is 4: it has started again and again without passing its self-check, which is not the fault of the network. Otherwise the failure is recorded, and the new version may be downloaded again. In every other case, an end of the daemon included, nothing is recorded, and it may be downloaded again as well.

From the switch to the restart, during the self-check and during the judgement, `check-update` and `apply-update` return `UPDATE_BUSY`, and automatic checks are left out.

After a return, `status` has `UPDATE_ROLLED_BACK` in `update_problem`, whatever the state of the tunnel, until another update waits to be installed, or the same version was downloaded again; the record goes then. The result code of `status` does not change.

A version does not raise the `schema_version` of a state file before it has passed its self-check: the previous one has to be able to write the file.

## Publishing

In two stages. The signing key never gets to GitHub, and what is signed has been built and compared on the computer of the owner:

1. **Draft.** The programs, `SHA256SUMS` and `install.sh` are built from the tag `vX.Y.Z` and uploaded to a draft release. A draft has no manifest, it is not public, and `latest` still names the previous release.
2. **Sign and publish.** On their own computer, the owner builds the tag again and compares every file of the draft with the result, byte for byte. The owner looks at the commit and the changes, and confirms. Only then is the manifest made, with the 180 days counted from now, and signed. The signature is verified with the public key built into this version; then the manifest and the signature are uploaded and the release is made public. At the end all ten files are downloaded from their public addresses and checked. If they are not the ones just built and signed, the release becomes a draft again.

A build is reproducible: the same tag and the same Go version give the same bytes.

Before the first stage, `scripts/check-release-key` compares the release public key in the source with that of the previous release and stops the release when it differs or is missing. There is no switch to skip it. A change of the key passes only when the commit to be released registers it, see below.

### Change of the release key

When the key is lost or somebody else has it, a version with another key takes over. `scripts/release-key-changes` in the commit to be released has a line for it: the version, the old public key and the new one. All three have to be exactly those of this release. The releases after it have the same key as the one before them, so the line does not matter to them.

- **An installed version refuses it.** It knows the old key alone, so every update signed with the new one is `UPDATE_SIGNATURE_INVALID`, and it goes on as it is. An update that it has downloaded before stays, and can still be installed.
- **The install command brings the new key.** The program that it downloads has the new key built in and checks itself with that. The highest version recorded on the computer stays or is raised, never lowered. A downloaded update that the old key signed is removed at the next start.
- From then on, the old key is good for nothing on that computer.

### Renewal

When no new version appears within the 180 days, the owner makes the manifest of the current version again and signs it:

- `version` and every item of `artifacts` (platform, digest and size) stay the same; only `issued_at` and `expires_at` change.
- `remotecc-release.json` and `remotecc-release.json.minisig` are replaced together, and nothing else is.
- The programs are not built again: the old manifest, which the owner signed, says what they are. It may have expired.
- A client that has downloaded this version already takes over the two new files and does not download the program again.

GitHub deletes the old files before it takes the new ones. In the meantime a client may get one old and one new file, which is `UPDATE_SIGNATURE_INVALID`, or find one missing, which is `UPDATE_FETCH_FAILED`. Its next check succeeds. `install.sh` stops at a missing file before it changes anything; with one old and one new file, install refuses with `BINARY_SIGNATURE_INVALID`. Running the command again helps.

## Worked sample

<!-- sample:manifest -->
```json
{
  "schema_version": 1,
  "version": "1.2.3",
  "issued_at": "2026-12-28T08:00:00Z",
  "expires_at": "2027-06-26T08:00:00Z",
  "artifacts": [
    {
      "os": "darwin",
      "arch": "amd64",
      "sha256": "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a",
      "size": 12345678
    },
    {
      "os": "darwin",
      "arch": "arm64",
      "sha256": "1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b",
      "size": 11223344
    }
  ]
}
```

The public key file:

<!-- sample:public-key -->
```text
untrusted comment: minisign public key CBB32B324DCC6BBB
RWS7a8xNMiuzyxoOIf8VakyhZPU6r4XWyU2BYsIxNbaSZFVkNHV+LF1/
```

The signature file:

<!-- sample:signature -->
```text
untrusted comment: signature from minisign secret key
RUS7a8xNMiuzy8ycx/16xNxHoh/bEWgq6ERT3Ob3e5rB93KCEpEEUfrT6UmBuu0R3BBaOA9S/Dd1kKU4jczO6m3H9XQnrAn0HQc=
trusted comment: remotecc 1.2.3
HSFQuoa9SNa9eexX8T+UoygXXeukito8nTTcpRpPCABNrOJzuNgEQHH9qZCiQm2H4JAvQ173sdYWA29B8Lb5BA==
```

The key was used once and its private key deleted.
