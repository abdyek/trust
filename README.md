# trust

`trust` holds the public keys [Umono](https://github.com/umono-cms/umono) trusts and verifies [minisign](https://jedisct1.github.io/minisign/) signatures with them. Umono and its [CLI](https://github.com/umono-cms/cli) verify every signature through this package, so the keys and the reader exist once.

The package carries no secret key and does not sign. Every signature is made offline, by hand. It does not touch the network, the file system or the clock: the caller downloads the signature and limits how much of the response it reads.

```sh
go get github.com/umono-cms/trust
```

## Keys

Two keys are embedded, one per purpose.

The **registry key** signs contracts and embed provider definitions:

```
untrusted comment: minisign public key FF93F835DAA967E3
RWTjZ6naNfiT/6JEdZFEcmm1K2n/xSsuLy9zcIaZ37Rxo2XVh1R3vs1d
```

The **release key** signs the `checksums.txt` of Umono and CLI releases:

```
untrusted comment: minisign public key 5DA0920628428106
RWQGgUIoBpKgXX7FU6J2RYfPLy/XUVkGmiyh72idNzgDklCdteg1Wv8w
```

If a key leaks or is lost, its replacement comes with a new version of `trust`, and from there with new versions of Umono and the CLI.

## Signed Files

Every kind of signed file has its own verifier. A verifier uses the key of its kind and requires the trusted comment to be the kind followed by the reference, so a signature of one kind or one reference cannot be served for another. A contract signature does not verify an embed definition.

| Kind | Verifier | Key | Signed file | Trusted comment |
| --- | --- | --- | --- | --- |
| Contract | `trust.Contract()` | registry | `contract.toml` | `contract umono/page@v0.1` |
| Embed | `trust.Embed()` | registry | the provider definition | `embed umono/youtube@v1.0` |
| Release | `trust.Release()` | release | `checksums.txt` | `release umono@v0.11.0`, `release cli@v0.6.0` |

```go
err := trust.Release().Verify(checksums, sig, "umono@v0.11.0")
if errors.Is(err, trust.ErrSignature) {
	// do not apply the release
}
```

`Verify` takes the bytes of the signed file, the bytes of the `.minisig` file and the reference without the kind. Every error wraps `ErrSignature`. Its text names the step that failed, for tests and logs.

## Format

A signature is accepted only when all of these hold, in this order:

1. The file has four lines separated by `\n`; a final newline is optional. Line 1 starts with `untrusted comment: `, and the rest of it is ignored. Line 3 starts with `trusted comment: `.
2. Line 2 is base64 of 74 bytes: the algorithm (2), the key id (8) and the signature (64).
3. The algorithm is `ED`, the signature of the BLAKE2b-512 hash of the file. This is the default of minisign 0.10 and later. `Ed`, the legacy format that signs the file itself, is rejected.
4. The key id is that of the verifier's key.
5. The signature verifies with Ed25519 over the BLAKE2b-512 hash of the file.
6. Line 4 is base64 of 64 bytes, the global signature. It verifies over the signature of line 2 followed by the text of the trusted comment.
7. The trusted comment is exactly the kind, a space and the reference.

The verification uses `crypto/ed25519` and `golang.org/x/crypto/blake2b`, not a minisign library.

Anyone can check a release by hand with minisign, which prints the trusted comment to compare with the expected one:

```sh
minisign -V -P RWQGgUIoBpKgXX7FU6J2RYfPLy/XUVkGmiyh72idNzgDklCdteg1Wv8w -m checksums.txt
```

## Testing With Your Own Key

The secret keys are in no repository, so the tests of Umono and the CLI cannot sign with them. `NewContractVerifier`, `NewEmbedVerifier` and `NewReleaseVerifier` take a public key, the second line of a minisign `.pub` file, so a test can verify signatures it makes with a key pair it generates.

Only tests call them. Production code always uses `Contract()`, `Embed()` and `Release()`, and a branch is checked for calls of the constructors outside `_test.go` files: there must be none.

## License

[MIT](LICENSE)
