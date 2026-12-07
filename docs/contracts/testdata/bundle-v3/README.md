# Device bundle v3 test vectors

**Test only.** The keys here belong to no real device; all addresses are documentation-reserved addresses.

Generated as a whole set by `make vectors` (`internal/tools/genvectors`); do not edit by hand. Every run
generates new signing keys in memory and discards the signing private keys after writing the public keys
and signatures; the `wg.key` and `client-key` in each zip are test-only device private keys generated
by the same run. The repository holds no signing private key.

- `vectors.json`: for each vector its name, description, expected result code `code` and first failing
  layer `layer` (0 means it passes); positive vectors also carry the hex of the global signature input;
  `params` is public information that makes the defect observable.
- `bundle-keyset.pub`: the test device bundle key set, several minisign public key files concatenated.
- `release-keyset.pub`: the test release key set; it cannot verify device bundles.
- `<vector name>/`: `device-bundle.zip` and `device-bundle.sha256`.

The validation layers are in [bundle-v3.md](../../bundle-v3.md), the signature format in [signing.md](../../signing.md).
