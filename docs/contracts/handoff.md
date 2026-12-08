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

2026-12-07: the private side's issuing tool (`wsctl`) issues signed v3 bundles on a development branch, and the private side acceptance passed with a one-time key (see "Private side acceptance result"). The change is not deployed yet. Where the signing key is generated and stored is decided (`wsctl` generates it on the executor, the private key lives in BWS), but the key has not been generated and its public key is not in the client yet; see "Open decisions". The employee-side bootstrap is not upgraded: employees who need to connect use the v3 client, and the v2 bundles already on the executor are rebuilt as v3 by `wsctl reissue`.

Before that, this repository delivered only the client's half: the contract, the test vectors, the acceptance tool, and one blind rehearsal with an independent issuing implementation (see below).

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

## Private side acceptance result

On 2026-12-07 the private side ran the acceptance steps above with the reworked `wsctl` issuing code (`payload` in `wsctl/hub-bundle.py`, signing in `wsctl/hub-minisign.py`):

- In a temporary directory outside the repository, a one-time minisign signing key was generated at run time (the private key only in memory, the public key file for the acceptance). The device SSH key came from `ssh-keygen -t ed25519 -N ''` (as `wsctl` does, with the default comment), the WireGuard key from `wg genkey`; the Hub host key, the Hub WireGuard public key and the desktop entry certificate were also test material made on the spot. Every address was a documentation address.
- The device ID and the employee ID were deliberately different: `vm_hostname` derives from the employee ID, `ssh_alias` and `tunnel_name` from the device ID. As `wsctl` does, the bundle had one line and no `mtu`.
- `expected.json` was written as the checkbundle README says, with only the sha256 of the two private keys.
- The contract files were those of `158deab`; the acceptance tool was built at `3d3ed9b`.

| Tool | Result |
| --- | --- |
| Development build, with the test public key injected | `OK`, all 18 fields match, exit code 0 |
| Release build (`VERSION=1.2.3`) | `BUNDLE_SIGNATURE_INVALID`, layer `signature`, exit code 1 |

The `wsctl` unit tests also check the signing code against the RFC 8032 test vectors, the sample in signing.md and the official minisign vectors (`ED` accepted, the legacy `Ed` refused), and that `wsctl`'s own structure checks accept every positive vector and refuse the schema, zip and manifest version negative vectors.

The material stayed in the temporary directory, never entered the repository, and was deleted after the acceptance.

### Answers to the open items of the blind rehearsal

Answered from what `wsctl` really does. All agree with the contract; no conflict that needs a contract change was found.

- Location: `vm_hostname` and `device_id`. Answer: neither derives from the other. `vm_hostname` is `oci-hub-` followed by the employee ID (rule `[a-z][a-z0-9-]{0,19}`, one VM per employee); `device_id` defaults to the employee ID and can be given at onboarding (same rule as the contract, up to 28 characters); `ssh_alias` and `tunnel_name` derive from `device_id`. Resolution: no contract change; the client must not assume `vm_hostname` is `oci-hub-` followed by `device_id`.
- Location: `tls_certificate_sha256`. Answer: taken from the frontend certificate digest in the employee's workspace record in BWS. `wsctl` generates the certificate once, when it sets up the VM browser entry, never rotates it, and deploys it to the VM's 8443 entry; bundling stops if the bundle's value differs from the BWS record. Resolution: part of the private side's process; no contract change.
- Location: `tool_version`. Answer: `wsctl` writes `3.0.0`, the version of the bundle format it issues (`2.0.0` in the v2 days), not the version of the `wsctl` code, and no pre-release version. Resolution: no contract change.
- Location: the comment of `client-key`. Answer: `wsctl` keeps `ssh-keygen`'s default comment (not empty); the client accepted it in the acceptance. Resolution: no contract change.
- Location: the trusted comment of `manifest.json.minisig`. Answer: `wsctl` writes the official minisign form `timestamp:<N>`, `file:manifest.json`, `hashed` (tab separated), with `N` taken from `issued_at`, so signing the same manifest again gives the same bytes. Resolution: as the rehearsal suggested, the document can state that the client does not interpret it.
- Location: the layout of `manifest.json` and zip details. Answer: `wsctl` writes key-sorted UTF-8 JSON with non-ASCII characters as they are; the zip comes from Python's `zipfile`, Deflate, external attributes holding only permission bits, timestamps fixed at 1980-01-01. The client accepted it in the acceptance.
- Location: `mtu`. Answer: `wsctl` does not write it; the MTU of the Hub's user-side WireGuard interface is 1280, the client's default.
- Location: the port of `endpoints`. Answer: the Hub's user-side WireGuard interface listens on UDP 51824, as the contract says; `wsctl` writes one line, whose host is that of the v2 `wireguard_endpoint`.

### Decided

- 2026-12-07, the project owner: the employee-side bootstrap (`onboarding/`) is not upgraded to v3. Existing employees do not bootstrap again; employees who need to connect use the v3 client.
- 2026-12-07, the project owner: one dedicated signing key signs every device bundle, shared with no release, SSH or TLS key. `wsctl` generates it on the executor and the private key lives in the issuer's secret store. A one-off script, `create-bundle-signing-key.py` (not a wsctl action), creates it and prints its public key; bundling only reads it.
- 2026-12-07: `wsctl` with v3 issuing is deployed (cf59544). `create-bundle-signing-key.py` created the production key on the executor, key id `A02AEA0A9D7907C6`, and the client's `embeddedBundleKeys` holds its public key.
- 2026-12-07, the project owner: the v2 bundles already on the executor are rebuilt as v3. When `wsctl reissue` finds a v2 bundle it rebuilds it from the same bundle request (same keys, addresses and pins) and replaces the old bundle only after the approval.

### Open decisions

These need the project owner; the private side has not done them:

- The first client release. On 2026-12-07 the project owner decided that the client is distributed through GitHub Releases of `blue126/remotecc-client` (`remotecc_darwin_<arch>` and `SHA256SUMS`), and the client README now tells the employee's assistant how to install from there. Release `v0.1.0` (macOS arm64 and amd64) was published on 2026-12-07. The real-Mac acceptance is done: on 2026-12-08 the release installed as the README says (`INSTALLED`, `CONNECTION_VERIFIED`) and a reinstall of another version stopped, then started the daemon; the owner decided not to require the login-window check after a reboot.
