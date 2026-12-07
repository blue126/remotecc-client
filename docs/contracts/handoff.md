# Device bundle contract handoff record

This document records the handoff of the device bundle v3 contract to the issuer (the private side), the acceptance steps and the results. All addresses in this document are documentation-reserved addresses; it contains no employee information, Hub addresses, credentials or personal accounts.

## What is handed over

| Item | Value |
| --- | --- |
| Contract document version | 1 |
| `schema_version` | 3 |
| Contract files | [bundle-v3.md](bundle-v3.md), [signing.md](signing.md), [bundle-v3.schema.json](bundle-v3.schema.json), [result-codes.md](result-codes.md), test vectors [testdata/bundle-v3](testdata/bundle-v3/README.md) and [testdata/minisign](testdata/minisign/README.md) |
| Commit that last changed the contract files | `158deab` (baseline at handoff `762bd82`) |
| Acceptance tool | `internal/tools/checkbundle`, described in its [README](../../internal/tools/checkbundle/README.md) |

Any incompatible change to the contract must raise `schema_version` and the contract document version of this document, and be accepted again.

## Contacts

Roles only, no personal accounts (decided 2026-12-07, pending confirmation by the project owner).

- Project owner: confirms the contract version, approves real device bundle public keys entering the built-in set.
- Private side maintainer: changes the issuing tool (`wsctl`) to issue v3, runs the acceptance steps below, records contract issues.

## Status and schedule

The private side's issuing tool (`wsctl`) currently issues v2 only. Changing it to v3 is the private side's responsibility; the schedule is open. This repository delivers only the client's half: the contract, the test vectors, the acceptance tool, and one blind rehearsal with an independent issuing implementation (see below).

The real private side acceptance is deferred: it is done after the private side supports v3 and before Story 1.12 (install reads the device bundle), and its result is added to this document.

## Acceptance steps

1. The private side issues a test device bundle with a **throwaway** signing key, delivers `device-bundle.zip` and `device-bundle.sha256`, and writes `expected.json` as described in the checkbundle README (only the sha256 of the two private keys).
2. The private side provides the minisign public key file of that signing key; take its second line.
3. Build two variants of the tool in the client repository:

   ```sh
   make checkbundle DEV_BUNDLE_KEYS=<second line of the public key file>   # development build, trusts this test key
   cp bin/checkbundle <temporary directory>/checkbundle-dev
   make checkbundle VERSION=1.2.3                      # release build, trusts only the built-in keys
   cp bin/checkbundle <temporary directory>/checkbundle-release
   ```

4. Put the three files in a temporary directory outside the repository and run each:
   - `checkbundle-dev <directory>`: should give `result: OK`, every field `一致` (matches), exit code 0;
   - `checkbundle-release <directory>`: should give `result: BUNDLE_SIGNATURE_INVALID`, exit code 1 (the test key is not in the built-in set).
5. Record the result in this document in the format below; on a mismatch fill in a "contract issue record".

## Material rules

- Acceptance material (device bundles, `expected.json`, the private side's public key) does not enter the repository; it stays in the temporary directory and is deleted after acceptance.
- No real device bundles, no production signing keys; test device bundles use documentation-reserved addresses only.
- No employee information, Hub addresses, credentials or personal accounts in the repository.
- A real device bundle public key enters the built-in set only when provided by the project owner, never injected through `DEV_BUNDLE_KEYS`.

## Contract issue record format

Each entry names only the field (or file or layer) and the symptom, never any field value, key or device bundle content:

```text
- Date: YYYY-MM-DD
  Source: private side acceptance / blind rehearsal
  Location: <field name, file name or layer name>
  Symptom: <checkbundle's result code and layer, or how each side understands it>
  Resolution: <change the contract document (raise the version) / change the issuer / change the client / open>
```

## Blind rehearsal result

On 2026-12-07, while the private side did not yet support v3, an independent issuing implementation stood in for the private side:

- The implementer read only `bundle-v3.md`, `signing.md`, `bundle-v3.schema.json` and the checkbundle README, not the client code or the test vectors. Deviation from the plan "read only bundle-v3.md and signing.md": the schema is a contract file referenced by `bundle-v3.md`, and the README was used only to write `expected.json`; the issuing program itself relied on the contract files only;
- in a temporary directory outside the repository, the issuing program was written with the Go standard library and Go's x/crypto module (blake2b, ssh); at run time it generated a throwaway signing key (the private key never touched disk) and device keys, and issued a device bundle with two routes (one with a Chinese name) and `mtu`;
- the official `minisign` was not used, and nothing was downloaded.

Results:

| Tool | Result |
| --- | --- |
| Development build, with that public key injected | `OK`, all 18 fields match, exit code 0 |
| Release build | `BUNDLE_SIGNATURE_INVALID`, layer `signature`, exit code 1 |
| `make cross VERSION=1.2.3 DEV_BUNDLE_KEYS=…` | Exits with an error, nothing built |

The material stayed in the temporary directory and did not enter the repository.

Unclear points in the contract documents noted by the implementer (location and symptom only), to be confirmed together during the private side acceptance:

- Location: `vm_hostname` and `device_id`. Symptom: the document does not say how they relate; the examples look like `oci-hub-` followed by `device_id`, but `device_id` is up to 28 characters and the suffix of `vm_hostname` up to 20, so long ids cannot be derived that way. Resolution: open (ask the private side for its current rule).
- Location: `tls_certificate_sha256`. Symptom: it does not say where the issuer gets the desktop entry certificate. Resolution: open (part of the private side's process).
- Location: `client-key`. Symptom: it does not say whether the comment of the OpenSSH private key may be empty. Resolution: open; the client requires only the format the document states.
- Location: the trusted comment of `manifest.json.minisig`. Symptom: its content is unconstrained; the sample uses `timestamp:N sample`, the official minisign uses tab-separated `timestamp`/`file`/`hashed`; it does not say whether the client reads it. Resolution: the document can state that the client does not interpret its content.
- Location: `tool_version`. Symptom: it does not say what a third-party issuing tool should put there, or whether a pre-release version is allowed (the schema allows it). Resolution: open.
- Location: the layout of `manifest.json` and zip details (creator version, timestamps, data descriptors, zip64). Symptom: that all are acceptable can only be inferred from "JSON white space is allowed" and the entry rules. Resolution: the document can state that whatever is not listed is not checked.
- Location: `mtu` in `expected.json`. Symptom: it does not say whether a declaration that omits `mtu` matches a device bundle that writes 1280 explicitly. Resolution: the checkbundle README now states that the effective values are compared, so the two match.
- Location: the links from both documents to the test vectors and the other contract files. Symptom: the rehearsal's implementer was not allowed to read these files and could check itself only against the 20-byte signature sample. Resolution: hand over the test vectors together at the real handoff.
