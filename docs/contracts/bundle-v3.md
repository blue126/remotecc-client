# Device bundle v3 contract

This is the device bundle contract between the issuer (the private side) and the remotecc client; a bundle issued according to it is accepted by the client. The machine-readable definition of the fields is [bundle-v3.schema.json](bundle-v3.schema.json), generated from the Go types and constraint table of `internal/core/bundle`; the signature format is in [signing.md](signing.md); the test vectors are in [testdata/bundle-v3](testdata/bundle-v3/README.md). All addresses in this document are documentation-reserved addresses.

## Outer layer

Two files are delivered:

- `device-bundle.zip`: the device bundle, at most 160 KiB (163840 bytes) of raw bytes.
- `device-bundle.sha256`: exactly 65 bytes, the sha256 of `device-bundle.zip` (64 lower-case hex digits) followed by one LF. No file name, no CRLF, no upper case.

The personal page delivers both in one delivery archive, `remotecc-device-bundle.zip`, so that a browser makes one download (Chrome blocks a second automatic download). The archive holds `device-bundle.zip` and `device-bundle.sha256` once each and may hold `README.md`; nothing else. It is at most 192 KiB (196608 bytes); every entry is a plain file, stored or deflated, not encrypted. The client reads the two files out of it in memory and validates them as below; anything wrong with the archive itself is `BUNDLE_INVALID`.

`install` without a path looks in `~/Downloads` for, each counted as one bundle:

- `device-bundle.zip` (a browser's later copy `device-bundle (1).zip`) with the digest of the same stem beside it;
- the delivery archive, also as `remotecc-device-bundle (1).zip` (Chrome) or `remotecc-device-bundle-1.zip` (Safari);
- the folder Safari or Archive Utility unpacks it into (`remotecc-device-bundle`, `remotecc-device-bundle 2`), when it holds `device-bundle.zip`.

None is `BUNDLE_NOT_FOUND`; more than one is `BUNDLE_AMBIGUOUS`, except an archive and the folder of the same stem holding the same two files, which are one download. A path given to `install` may be either file or the folder.

## Inner files

The zip holds exactly 5 entries, each of the following names (exact ASCII) once:

| File | Content |
| --- | --- |
| `manifest.json` | The manifest, see below |
| `manifest.json.minisig` | The signature of the raw bytes of `manifest.json`, see [signing.md](signing.md) |
| `client-key` | The device's ssh private key: an ed25519 private key in OpenSSH format without a passphrase, LF line endings; the file starts with the BEGIN line of an OpenSSH private key and ends with the matching END line plus exactly one LF, with nothing else before or after |
| `known_hosts` | Exactly one line `<ssh_gateway> ssh-ed25519 <base64>` plus LF |
| `wg.key` | The device's WireGuard private key: the standard base64 (44 characters, with padding) of a 32-byte X25519 private key plus LF, the same as the output of `wg genkey`. The issuer must write a clamped private key (first byte `& 248`, last byte `& 127 \| 64`); the receiver does not check the clamping |

The three parts of `known_hosts` are separated by one space each; there is no comment and no second line is allowed. `<base64>` is the standard base64 of the SSH public key wire blob: a 4-byte big-endian length 11 followed by `ssh-ed25519`, then a 4-byte big-endian length 32 followed by the 32-byte public key, 51 bytes in all.

Sizes count uncompressed bytes: a single file at most 64 KiB (65536 bytes), the 5 files together at most 128 KiB (131072 bytes); exactly the limit is valid.

Rules for zip entries:

- The compression method is Store (0) or Deflate (8) only, no encryption, and names contain no path separator.
- All are regular files. When the creator is Unix or macOS (the high byte of version made by is 3 or 19), the file type bits in the high 16 bits of the external attributes decide: 0 (permission bits only, the common layout of Python `zipfile.writestr`) and regular file (octal `0100000`) are both accepted; symbolic links, directories and other types are refused. For other creators only entries with the MS-DOS directory attribute (`0x10`) are refused.
- Every entry decompresses completely to its end with a correct CRC.

## manifest.json

A single UTF-8 encoded JSON object, without a BOM; JSON white space (space, tab, CR, LF) is allowed before and after the object. Key names are case-sensitive; the root object, each item of `endpoints` and `files_sha256` (all three levels) allow no unlisted fields; everything except `mtu` is required; no field may be `null` (omit `mtu` when it is not needed). No level may have duplicate keys (compared by the key names with escapes undone), and strings must not contain unpaired Unicode surrogates (including escapes such as `\uD800`). Integer fields must be written as integer text; `1280.0` and `128e1` are both invalid.

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | integer | Fixed at 3 |
| `tool_version` | string | Version of the issuing tool, SemVer 2.0.0, without a `v` prefix |
| `profile` | string | Fixed at `oci-hub` |
| `device_id` | string | `^[a-z][a-z0-9-]{0,27}$` |
| `vm_hostname` | string | `^oci-hub-[a-z][a-z0-9-]{0,19}$` |
| `ssh_user` | string | Fixed at `employee` |
| `ssh_alias` | string | Equals `oci-hub-` followed by `device_id` |
| `ssh_gateway` | string | IPv4 address of the workspace, no leading zeros in any part |
| `access_mode` | string | Fixed at `mosh` |
| `mosh_ports` | string | Fixed at `60000:61000` |
| `wireguard_address` | string | Device address: IPv4 followed by `/32`; not equal to `ssh_gateway`, not a loopback, link-local, multicast or unspecified address |
| `tunnel_name` | string | Derived from `device_id`, see below |
| `wireguard_public_key` | string | WireGuard public key of the Hub, standard base64 of 32 bytes, with padding |
| `client_wireguard_public_key` | string | WireGuard public key of the device, same format; must be the public key derived from `wg.key` |
| `desktop_url` | string | Equals `https://` followed by `ssh_gateway` followed by `:8443/` |
| `tls_certificate_sha256` | string | sha256 of the DER of the desktop entry's leaf certificate, 64 lower-case hex digits |
| `endpoints` | array | 1 to 8 items; the first is the default route |
| `issued_at` | string | Issue time `YYYY-MM-DDTHH:MM:SSZ`, UTC, no fractional seconds, must be a date and time that really exists; year 0001 to 9999, seconds 00 to 59 (leap seconds are not accepted) |
| `files_sha256` | object | sha256 of the other three inner files, see below |
| `mtu` | integer, optional | 1280 to 1500; when omitted the client uses 1280 |

Differences from v2: `schema_version` is 3; `wireguard_endpoint` is removed; `endpoints`, `issued_at`, `files_sha256` and the optional `mtu` are added; the other fields are unchanged.

Every pattern in the schema must match the whole value. In Python check with `re.fullmatch`: the `$` of `re.match` lets a trailing newline through.

### endpoints

Each item has exactly two fields:

- `name`: the route name, which may be Chinese. 1 to 32 Unicode code points, no white space characters (Unicode White_Space) and no control characters (category Cc); no normalization; items must not repeat, repetition being judged by the UTF-8 bytes with escapes undone.
- `host`: a dotted IPv4 address without leading zeros, or a lower-case DNS name. A DNS name has at least two labels; labels consist of `[a-z0-9-]`, are 1 to 63 characters long and do not start or end with `-`; the last label is not all digits; the total length is at most 253; no trailing dot. No port: the WireGuard port is fixed at UDP 51824.

### files_sha256

Exactly three keys `client-key`, `known_hosts`, `wg.key`; each value is the sha256 of the raw bytes of the corresponding inner file (uncompressed, including the trailing LF), 64 lower-case hex digits. `manifest.json` is signed, so the signature covers these three files too.

### tunnel_name

`tunnel_name` equals `wh-` followed by the first 8 characters of the lower-case hex of SHA-256(`oci-hub:` ‖ `device_id`); the input is ASCII bytes without a newline. For example, for the `device_id` `demo` it is `wh-a4ec15df`.

## schema_version rules

The client accepts only 3. Missing or not an integer is handled as an invalid manifest; an integer other than 3 (including 2 and higher versions) is handled as an unsupported version. Every incompatible change must raise this number.

## Validation layers

The client validates in the order below; the first layer that fails decides the result code, and the later layers are not run; on failure the system is not changed in any way. The meanings of the result codes are in [result-codes.md](result-codes.md).

1. Outer digest: `device-bundle.sha256` is well-formed and matches the zip, and the zip is at most 160 KiB. Otherwise `BUNDLE_INVALID`.
2. Zip structure: check the name, count, type and compression method of each raw entry, then read every entry to its end. Reading must be bounded: counting the bytes actually decompressed, stop at once when a single entry exceeds 64 KiB or the running total exceeds 128 KiB; do not decompress completely before checking the size, and do not trust only the sizes declared in the zip headers. Otherwise `BUNDLE_INVALID`.
3. Signature: parse the signature file, find the public key by key id in the device bundle key set, verify the signature and the global signature. Otherwise `BUNDLE_SIGNATURE_INVALID`. The JSON is not parsed when the signature fails.
4. Raw JSON and version: first check the raw bytes (syntax, a single object, duplicate keys, surrogates); failure is `MANIFEST_INVALID`. Then look at `schema_version`: missing or not an integer is `MANIFEST_INVALID`, an integer other than 3 is `MANIFEST_UNSUPPORTED`.
5. Schema: types, required, closed, constants, patterns, ranges. Otherwise `MANIFEST_INVALID`. An off-the-shelf JSON Schema library alone is not enough; two more checks belong to this layer:
   - the number text of an integer field must be integer text; standard validators let `1280.0` through as an integer;
   - a string with a pattern must not contain control characters; in some libraries (such as Python's) `$` lets a trailing LF through.
6. File contents and semantics:
   - first compare the three values of `files_sha256`; any mismatch is `BUNDLE_INVALID`, before any derived check;
   - then check the format and host of `known_hosts` (which must equal `ssh_gateway`) and whether `wg.key` and `client-key` parse; failure is `BUNDLE_INVALID`;
   - last check the rules a schema cannot express; failure is `MANIFEST_INVALID`: `issued_at` is a real date, the code point count, characters and uniqueness of `name`, the remaining rules of `host`, the derived values (`ssh_alias`, `tunnel_name`, `desktop_url`), the restrictions on the device address, and that the public key derived from `wg.key` equals `client_wireguard_public_key`.

## Test vectors

Each vector in `testdata/bundle-v3/` is a complete device bundle; `vectors.json` states its expected result code and first failing layer. A receiver that implements the layers above should get the annotated result code for every vector. The vectors are generated as a whole set by `make vectors`; their keys are for tests only.
