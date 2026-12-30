# go-pkcs11-sample

A small Go program that uses CryptKeeper keys through the
[pkcs11-cryptkeeper](https://github.com/cryptkeeperhq/pkcs11-cryptkeeper)
PKCS#11 module, using the [`miekg/pkcs11`](https://github.com/miekg/pkcs11)
bindings.

It initializes the module, logs in, lists every key on the token, then runs
live operations with whatever it finds:

- RSA sign/verify (`CKM_SHA256_RSA_PKCS`)
- ECDSA sign/verify (`CKM_ECDSA_SHA256`)
- ML-DSA sign/verify through the vendor mechanism (`CKM_CK_ML_DSA`)
- AES encrypt/decrypt round trip (`CKM_AES_CBC_PAD`)

## Prerequisites

- The module built: `cargo build --release` in `../pkcs11-cryptkeeper`
  (produces `target/release/libckpkcs11.dylib` on macOS, `.so` on Linux)
- A running CryptKeeper server reachable per `pkcs11.json`
- `pkcs11.json`, `ca.pem`, `cert.pem`, and `key.pem` in the cryptkeeperhq
  root (`../`), which is where the module's client identity lives
- Go with cgo enabled (miekg/pkcs11 is a cgo package; a C compiler must be
  installed)

## Run

```bash
go mod tidy
go run .
```

The program sets `CK_PKCS11_CONFIG` to `../pkcs11.json` itself before
initializing the module, so no environment setup is needed. Paths can be
overridden:

```bash
go run . -module /path/to/libckpkcs11.dylib -config /path/to/pkcs11.json
```

Any PIN works (the sample uses `0000`). Login identity is the client
certificate from `pkcs11.json`, not the PIN; see the module README.
