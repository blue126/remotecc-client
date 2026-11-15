# Contracts

External contracts of the remotecc client. The Go types are the single source
of truth (AD-17); JSON Schemas here are generated from them. A drift check
will run in CI once CI is added in a later story.

Planned contents (added by later stories):

- `bundle-v3.md` and its generated schema: device bundle manifest v3
- `releases.md`: release manifest
- `signing.md`: minisign format and key sets, with signed test vectors
- `cli-output.md` and `cli-output.schema.json`: one-line JSON CLI output

Examples use documentation-reserved addresses only. No employee data, Hub
addresses or credentials belong in this directory.
