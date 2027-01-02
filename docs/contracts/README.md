# Contracts

External contracts of the remotecc client. The Go code is the single source
of truth (AD-9, AD-17); the files listed under "Generated" are rendered from
it and must not be edited by hand.

This directory is written in English, an exception to the client's rule
"docs in Chinese, code comments in English"; the user-facing copy it shows
(the result code texts in `result-codes.md` and the TUI copy in
`tui-copy.md`) stays Chinese, except the CLI, which shows only English.

## Generated

Rendered by `make generate` (`go generate ./...`).

From the result code registry in `internal/core/codes`:

- `result-codes.md`: every result code with its meaning, next step and exit
  code, plus the exit code categories, and the English copy the CLI shows.
  The README refers to this table.
- `tui-copy.md`: the short label and next step the TUI shows for each result
  code. The TUI reads them from the registry at run time; the table is for
  reference only.
- `cli-output.schema.json`: JSON Schema (draft 2020-12) of the single JSON
  line every CLI subcommand writes to stdout when stdout is not a terminal,
  or with `--json` (since the terminal output of 2026-12; scripts and
  assistants see no change). In a terminal stdout gets English text for
  people instead, ending with the result code in parentheses; `--verbose`
  adds the technical detail. The envelope is fixed; a
  subcommand adds its own non-secret fields after it. `status` adds the
  daemon's `daemon_version`, `device_id`, `tunnel`, `route`,
  `route_active` and `accel_join` (both null with a daemon that does not
  report them), `last_handshake`, `auto_check`, `vm_hostname`,
  `desktop_url` and `problem`, the result code for why there is no tunnel
  although one is wanted (`ROUTE_CONFLICT`, else null); that is then also the
  `code` and the exit code of `status`, and of `verify`. `update_problem` is
  the result code for what went wrong with the last update
  (`UPDATE_ROLLED_BACK`, else null) and changes neither. `status --logs` also
  adds `logs`, the lines of the daemon's recent log, oldest first. When the
  log cannot be fetched in full, `logs` has the lines until then and `code`
  says why (for example `COMMAND_REJECTED` from an older daemon); a `problem`
  keeps its own `code`, and then only the note on stderr says so. `verify`
  adds `checks`, the state (`ok`, `failed`, `skipped`) of each check in the
  order daemon, tunnel, handshake, tls_pin, ssh, workspace, and the device
  fields it got from the daemon. Both add `version`, the CLI's own.
  `check-update` and `apply-update` have the result code of the daemon and add
  `version` too. `check-update` adds `pending_update`, the version that waits
  to be installed after the check, whatever its code; null when there is none
  or when it could not be read. `apply-update` adds `update`, the version that
  waited when the command began; null when there was none, which is
  `UPDATE_BUSY`, or when it could not be read. When either command reached the
  daemon but no answer came within 5 minutes, or the connection ended before
  it, the code is `UPDATE_BUSY` and a note on stderr says that the update may
  still be in progress. After an `OK` of `apply-update` the new version may
  still give way to the previous one; `status` shows the final result after
  about two minutes. These fields are absent with `INVALID_ARGUMENT` and
  `UNSUPPORTED_ENVIRONMENT`.

From the manifest types in `internal/core/bundle`:

- `bundle-v3.schema.json`: JSON Schema (draft 2020-12) of the device bundle
  manifest v3.

From the message types, the command table and the constraint table in
`internal/core/control`:

- `control-v1.schema.json`: JSON Schema (draft 2020-12) of one line of the
  control protocol between the daemon and its clients: hello, request and
  response, with the status data, the logs data (`$defs/logs_data`, one page
  of `logs`) and the arguments of every command under `$defs`. The envelope,
  hello, status data and logs data are open; the arguments of a command are
  closed. Rules a schema cannot express are in its descriptions.
  Members added to the status data are compatible within 1.0: since Story
  1.11 it also carries `employee_state_dir`, `vm_hostname`,
  `tls_certificate_sha256` and `desktop_url`, which `remotecc verify` needs
  without reading the employee's files, and since Story 2.4
  `pending_update`, the version of an update that waits to be installed
  (null until the daemon checks for updates), and since Story 2.5 `routes`,
  the route names of the device in bundle order, from which the TUI lets
  the employee pick one for `route` (null when `device_id` is). Since Story
  7.3 it carries `route_active`, the route that carries the traffic, which
  differs from the selected `route` while the daemon falls back from 加速 to
  普通 (null without a tunnel), and `accel_join`, how far joining 加速 is:
  `none`, `joining`, `joined` or `failed`. A client that finds no
  `accel_join` talks to an older daemon, which never falls back. Since Story
  2.2 it carries `problem`, a result code for why there is no tunnel although
  one is wanted: `ROUTE_CONFLICT` while another network interface holds the
  workspace or device address, else null. Since Story 4.4 it carries
  `update_problem`, a result code for what went wrong with the last update:
  `UPDATE_ROLLED_BACK` after the previous version was restored, until an
  update waits to be installed, which may be the same version again, else
  null. The `code` of the response stays `OK`.

From the state file types and their constraint tables in
`internal/core/state`:

- `state-v1.schema.json`, `device-v1.schema.json`,
  `antirollback-v1.schema.json`: JSON Schemas (draft 2020-12) of the three
  state files in the install directory: the installation state with the
  registered employee, the device parameters taken from the device bundle,
  and the anti-rollback record. Every object is open: unknown members are
  ignored. `antirollback.json` keeps them when it changes; `state.json` keeps
  them when the route, `auto_check` or `update_switch` changes, but install
  replaces the whole file; install replaces `device.json` as a whole. A file
  of a higher `schema_version` is read by the fields this version knows but
  never written. Integers are plain decimal digits; the client treats `1.0` or
  `1e0` as corrupt. The rules of the device fields and of `issued_at` are those of the
  manifest. Rules a schema cannot express (byte and numeric limits, the file
  size, conditions between fields) are in the descriptions.

From the manifest types and their constraint table in `internal/core/update`:

- `release-v1.schema.json`: JSON Schema (draft 2020-12) of the release
  manifest `remotecc-release.json`. Its objects are open: unknown members are
  ignored.

`go test ./...` fails when one of these files differs from its Go source, and
`make check-generated` fails when a regenerated file differs from the
committed one.

## Written by hand

- `bundle-v3.md`: the device bundle v3 contract: outer and inner files,
  manifest fields and the order of validation.
- `signing.md`: minisign signature format and key sets, with a worked sample.
- `releases.md`: the release contract: assets, the release manifest, its
  signature, the order of validation and how a release is published, with a
  worked sample.
- `handoff.md`: the handoff of the contract to the issuer: contract version,
  roles, acceptance steps, rules for acceptance material, the format for
  contract issues and the result of the blind rehearsal.

## Acceptance tool

`internal/tools/checkbundle` (`make checkbundle`) checks an issuer's bundle
with the same function install uses and compares it field by field with the
issuer's declaration (`expected.json`). A development build trusts extra test
keys given as `DEV_BUNDLE_KEYS`; release builds ignore them. It prints only
result codes, layers, field names and whether each field matches. Its README
describes the declaration format; it is not part of the release binaries.

## Test vectors

`testdata/bundle-v3/` holds complete signed device bundles with their expected
result code and first failing layer. `make vectors` replaces the whole set
with one signed by new throwaway keys; it is not part of `make generate`,
because its output is random. The device keys inside the zips are for tests
only; no signing key is ever written.

`testdata/minisign/` holds a message signed with the official `minisign` tool
and the public key; the client's signature verification is tested against it.
Its README tells how it was made.

`testdata/release-v1/` holds the sample manifest of `releases.md`, signed with
the official `minisign` tool, and the public key. Its README tells how it was
made.

Examples use documentation-reserved addresses only. No employee data, Hub
addresses or credentials belong in this directory.
