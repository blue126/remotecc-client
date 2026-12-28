# Release manifest v1 test vector

**Test only.** The sample of [releases.md](../../releases.md), signed by the official `minisign` 2.0.1 (Homebrew, macOS)
with a throwaway Ed25519 key, to check the verification code this repository wrote itself. The private key was deleted
right after signing. The digests and sizes belong to no real program. The format is in [signing.md](../../signing.md).

- `remotecc-release.json`: the manifest.
- `remotecc-release.json.minisig`: its signature.
- `minisign.pub`: the public key file.

The commands (`-E` because the default key type of minisign 2 is not Ed25519; `-W` because the key is thrown away):

```
minisign -G -E -W -p minisign.pub -s sec.key
minisign -S -s sec.key -m remotecc-release.json -t 'remotecc 1.2.3'
rm sec.key
```

The official tool accepts it too: `minisign -Vm remotecc-release.json -p minisign.pub`.

`releases.md` shows the same three files; `go test ./internal/core/update` compares them byte for byte. Do not edit by
hand. Signing again needs a new key, so the whole set and the sample must be replaced together.
