// Package xyoprotocol is the foundation pure-Go (zero-CGO) library for XYO Protocol 2.0,
// mirroring sdk-protocol-js.
//
// It has zero dependency on xyo-client or xl1-protocol and is organized into four packages:
//
//   - github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account
//     Classical secp256k1 Accounts (RFC 6979 low-S compact signatures, Keccak-256 addresses,
//     ES256K JWT), BIP-39/BIP-32/BIP-44 HDWallets, Post-Quantum ML-DSA-65 (FIPS 204)
//     QuantAccounts & BIP-85 QuantHDWallets with Bech32m qm65 addresses, and PreviousHashStore.
//
//   - github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload
//     JS-conformant canonical JSON serialization, SHA-256 root hash & dataHash computation,
//     radix-1000 $version encoding/validation, schema validation, concrete core payloads,
//     Local/Qualified Sequences, and HURI parsing.
//
//   - github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness
//     BoundWitness & QueryBoundWitness models, fluent builders, sequential multi-party
//     CosignBoundWitness, structural & cryptographic validation (secp256k1 + ML-DSA-65),
//     and BoundWitnessWrapper.
//
//   - github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest
//     Dual-algorithm (secp256k1 / ml-dsa-65) test identity helpers and shared cross-SDK
//     test-vector cache loader & SHA-256 verifier (mirroring @xyo-network/sdk-protocol-test).
package xyoprotocol
