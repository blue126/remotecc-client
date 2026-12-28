# Signature format

Device bundles and release manifests are signed in minisign's prehashed format (algorithm identifier `ED`), each with a key of its own:

| Signed | Message: the raw bytes of | Signature file |
| --- | --- | --- |
| Device bundle | `manifest.json` | `manifest.json.minisig`, inside the bundle |
| Release manifest | `remotecc-release.json` | `remotecc-release.json.minisig`, a release asset |

The `files_sha256` of `manifest.json` records the digests of the other three inner files, so the signature covers the whole device bundle, see [bundle-v3.md](bundle-v3.md). The release manifest records the digests of the programs, see [releases.md](releases.md).

## Public key file

Two lines, LF line endings:

```
untrusted comment: <any text>
<base64>
```

`<base64>` decodes to 42 bytes: `Ed` (2 bytes) ‖ key id (8 bytes) ‖ Ed25519 public key (32 bytes). The identifier in a public key file is always `Ed`, whatever the signature algorithm. All base64 uses the standard alphabet with padding. Only canonical encoding is accepted: no white space or line breaks inside, and unused trailing bits are 0. This holds for the base64 in both public key files and signature files.

## Signature file

Exactly 4 lines, LF line endings, ending with LF; CRLF is not accepted, nor are extra lines.

| Line | Content |
| --- | --- |
| 1 | `untrusted comment: ` followed by any text. Not protected; the client does not use it |
| 2 | base64(`ED` ‖ key id ‖ signature), 2 + 8 + 64 = 74 bytes decoded |
| 3 | `trusted comment: ` followed by the trusted comment, protected by the global signature |
| 4 | base64(global signature), 64 bytes decoded |

- signature = Ed25519(private key, BLAKE2b-512(message)), BLAKE2b with 64 bytes of output and no key.
- global signature = Ed25519(private key, the 64-byte signature at the end of decoded line 2 ‖ trusted comment). The trusted comment is the raw bytes of line 3 after the exact prefix `trusted comment: ` and before the line's LF, not trimmed. This input is not hashed with BLAKE2b again and contains neither the algorithm identifier nor the key id.

Only `ED` is accepted. The legacy `Ed` (signing the message directly) is refused even when cryptographically valid. Recent minisign versions produce `ED` by default; older versions need `-H`. The key must be an Ed25519 key: minisign 2 creates another type (SLH-DSA) unless it is given `-E`, and the client refuses keys and signatures of that type.

## key id

In the files a key id is 8 little-endian bytes; documents and tools display it as one number in upper-case hex. The key id displayed as `0123456789ABCDEF` has the bytes `EF CD AB 89 67 45 23 01` in the file.

The client picks the public key by the key id in line 2 and ignores any key id written in an untrusted comment.

## Key sets

The client has two disjoint built-in key sets:

- the device bundle key set: verifies device bundles only;
- the release key set: verifies release manifests only. It holds exactly one key, the owner's, and is a constant that no build option changes.

A key id that is not in the device bundle key set, or a signature by another key, is `BUNDLE_SIGNATURE_INVALID`; so is a device bundle signed by a release key. For a release manifest the same failures, and a signature by a device bundle key, are `UPDATE_SIGNATURE_INVALID`.

## Verification steps

1. Parse the signature file by the format above; a mismatch fails.
2. The algorithm identifier in line 2 must be `ED`.
3. Take the public key by key id from the key set for what is being verified; if there is none, fail.
4. Verify the signature with that public key; the input is BLAKE2b-512(message).
5. Verify the global signature with the same public key.

A failure at any step is `BUNDLE_SIGNATURE_INVALID` for a device bundle and `UPDATE_SIGNATURE_INVALID` for a release manifest.

## Worked sample

The message is the line below, 20 bytes, without a trailing newline:

<!-- sample:message -->
```text
{"schema_version":3}
```

The public key file (key id displayed as `0123456789ABCDEF`):

<!-- sample:public-key -->
```text
untrusted comment: minisign public key 0123456789ABCDEF
RWTvzauJZ0UjAU0h2pB+NqGsZLwDyE11JugnbJst9Gl6rC6V4BRfCIWW
```

The four lines of the signature file:

<!-- sample:signature -->
```text
untrusted comment: signature from minisign secret key
RUTvzauJZ0UjAQvxUADfaMvReXNfHpGxsacRs6E7U5L1x0Mfu5/yJFqhcRabKskEX1EZ2nVxTYBjvpQLxikGwxwCHyp8GaX4Kw0=
trusted comment: timestamp:1795161600 sample
feFDCIPpVb1zce6+22+olSbvIpzjvOmj9NWeHA10QqPf0FB6/6+Jz1eF6JCUYqh8xTJirdu5PZZJcrnc5dmgCg==
```

The input of the global signature (hex): the first 64 bytes are the signature at the end of line 2, followed by the trusted comment `timestamp:1795161600 sample`:

<!-- sample:global-input -->
```text
0bf15000df68cbd179735f1e91b1b1a711b3a13b5392f5c7431fbb9ff2245aa171169b2ac9045f5119da75714d8063be940bc62906c31c021f2a7c19a5f82b0d74696d657374616d703a313739353136313630302073616d706c65
```

The sample's key was used once and its private key discarded; `go test ./internal/tools/genvectors` verifies the sample again. More samples are in [testdata/bundle-v3](testdata/bundle-v3/README.md), where every positive vector records its own global signature input.

Reference vectors produced by the official `minisign` (public key, message, two `ED` signatures that must pass and one legacy `Ed` signature that must be refused) are in [testdata/minisign](testdata/minisign/README.md); `go test ./internal/core/trust` checks them with the client's verification code.
