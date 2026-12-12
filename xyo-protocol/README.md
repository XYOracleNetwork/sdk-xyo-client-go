# xyo-protocol

Foundation pure-Go (zero-CGO) module for **XYO Protocol 2.0**, mirroring [`sdk-protocol-js`](https://github.com/XYOracleNetwork/sdk-protocol-js).

This module has **zero** dependency on `xyo-client` or `xl1-protocol` and is structured so it can be extracted cleanly into its own standalone repository (`sdk-protocol-go`).

## Packages

- `xyo-protocol/account` — `Secp256k1Account` (RFC 6979 low-S compact signatures), `HDWallet` (BIP-39/32/44 with parent fingerprint tracking), `QuantAccount` (NIST FIPS 204 ML-DSA-65), `QuantHDWallet` (BIP-85), Bech32m `qm65` addresses, ES256K JWT (`CreateJWT`/`VerifyJWT`/`DecodeJWT`), unified signature verification, and `PreviousHashStore`.
- `xyo-protocol/payload` — JS-conformant canonical JSON serialization (with max nesting depth protection), SHA-256 `Hash`/`DataHash`, radix-1000 `$version`, schema validation, core payload types, sequences, HURI, and `PayloadWrapper`.
- `xyo-protocol/boundwitness` — `BoundWitness`, `QueryBoundWitness`, fluent builders, process-wide `WithBuildLock`, multi-party `CosignBoundWitness`, structural & cryptographic validation (`ValidateCore`), and `BoundWitnessWrapper`.
- `xyo-protocol/xyotest` — Dual-algorithm (`secp256k1` / `ml-dsa-65`) test identities, shared test-vector cache loader & SHA-256 verifier, and in-memory HTTP handler client helper (mirroring `@xyo-network/sdk-protocol-test`).
