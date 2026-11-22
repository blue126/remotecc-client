# Contracts

External contracts of the remotecc client. The Go code is the single source
of truth (AD-9, AD-17); the files listed under "Generated" are rendered from
it and must not be edited by hand.

## Generated

Rendered by `make generate` (`go generate ./...`) from the result code
registry in `internal/core/codes`:

- `result-codes.md`: every result code with its meaning, next step and exit
  code, plus the exit code categories. The README refers to this table.
- `tui-copy.md`: the short label and next step the TUI shows for each result
  code. The TUI reads them from the registry at run time; the table is for
  reference only.
- `cli-output.schema.json`: JSON Schema (draft 2020-12) of the single JSON
  line every CLI subcommand writes to stdout.

`go test ./...` fails when one of these files differs from the registry, and
`make check-generated` fails when a regenerated file differs from the
committed one.

## Planned

Added by later stories:

- `bundle-v3.md` and its generated schema: device bundle manifest v3
- `releases.md`: release manifest
- `signing.md`: minisign format and key sets, with signed test vectors

Examples use documentation-reserved addresses only. No employee data, Hub
addresses or credentials belong in this directory.
