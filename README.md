[![logo][]](https://xyo.network)

# sdk-xyo-client-go

[![go-ci][]][go-ci-link]

> The XYO Foundation provides this source code available in our efforts to advance the understanding of the XYO Protocol and its possible uses. We continue to maintain this software in the interest of developer education. Usage of this source code is not intended for production.

## Table of Contents

- [sdk-xyo-client-go](#sdk-xyo-client-go)
  - [Architecture (3-Library Go Multi-Module Monorepo)](#architecture-3-library-go-multi-module-monorepo)
  - [Modules](#modules)
  - [Installation](#installation)
  - [Quick Start](#quick-start)
    - [Accounts, HD Wallets, ES256K JWT & Post-Quantum ML-DSA-65](#accounts-hd-wallets-es256k-jwt--post-quantum-ml-dsa-65)
    - [Payloads & BoundWitnesses](#payloads--boundwitnesses)
    - [NodeClient, ArchivistWrapper & XyoPanel](#nodeclient-archivistwrapper--xyopanel)
    - [XL1 Chain Protocol (Amounts, Transactions & JSON-RPC)](#xl1-chain-protocol-amounts-transactions--json-rpc)
  - [Shared Test Vectors](#shared-test-vectors)
  - [Building & Testing](#building--testing)
  - [Maintainers](#maintainers)
  - [License](#license)
  - [Credits](#credits)

## Architecture (3-Library Go Multi-Module Monorepo)

Primary pure-Go (zero-CGO) SDK for **XYO Protocol 2.0** and the **XL1 Chain Protocol**, built as a sister repository to [`sdk-xyo-client-js`](https://github.com/XYOracleNetwork/sdk-xyo-client-js), [`sdk-xyo-client-python`](https://github.com/XYOracleNetwork/sdk-xyo-client-python), [`sdk-xyo-client-android`](https://github.com/XYOracleNetwork/sdk-xyo-client-android), and [`sdk-xyo-client-swift`](https://github.com/XYOracleNetwork/sdk-xyo-client-swift).

This repository is structured as a Go multi-module workspace (`go.work`) containing three strictly layered libraries with one-way dependencies (enforced by automated AST boundary tests in [`integration/architecture_boundaries_test.go`](integration/architecture_boundaries_test.go)):

```text
               ┌────────────────────────┐
               │      xyo-protocol      │  mirrors sdk-protocol-js
               │  (account, payload,    │  (extractable to sdk-protocol-go)
               │ boundwitness, xyotest) │
               └──────────┬─────────────┘
                          │
            ┌─────────────┴─────────────┐
            ▼                           ▼
┌───────────────────────┐   ┌───────────────────────┐
│      xyo-client       │   │     xl1-protocol      │
│ mirrors sdk-xyo-      │   │ mirrors xl1-protocol  │
│ client-js (module,    │   │ (denominations, tx,   │
│ node, archivist,      │   │ block, validation,    │
│ witness, panel)       │   │ JSON-RPC viewers/eng) │
└───────────────────────┘   └───────────────────────┘
```

## Modules

- [`xyo-protocol`](xyo-protocol/README.md) (`github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol`) — Zero-workspace-dependency XYO Protocol 2.0 foundation:
  - `account` — Classical `secp256k1` accounts (RFC 6979 deterministic low-S 64-byte compact signatures, Keccak-256 20-byte addresses), ES256K JWT signing & verification (`CreateJWT`, `VerifyJWT`, `DecodeJWT`), BIP-39/BIP-32/BIP-44 `HDWallet` with parent fingerprint tracking & redacted key formatting, Post-Quantum NIST FIPS 204 **ML-DSA-65** `QuantAccount` & BIP-85 `QuantHDWallet` (`qm65` Bech32m addresses), unified address-dispatched signature verification, and `PreviousHashStore` (memory & JSON file with compare-and-swap).
  - `payload` — JS-conformant canonical JSON serialization (UTF-16 key order, recursive array sorting, depth-0 `_`/`$` meta exclusion, max nesting depth guard, `null` preservation, no HTML escaping), SHA-256 `Hash` & `DataHash`, radix-1000 `$version` encoding/validation, schema validation, concrete core payloads, `LocalSequence`/`QualifiedSequence`, and `Huri`.
  - `boundwitness` — `BoundWitness`, `QueryBoundWitness`, fluent builders with process-wide build locking (`WithBuildLock`), multi-party `CosignBoundWitness`, `IsPartiallySigned`, structural + cryptographic validation (`ValidateCore`, `ValidateBoundWitness`) supporting both `secp256k1` and `ml-dsa-65`, and `BoundWitnessWrapper`.
  - `xyotest` — Dual-algorithm (`secp256k1` / `ml-dsa-65`) test harness, shared SHA-256-verified vector loader, and sandbox-safe in-memory `http.Client`.
- [`xyo-client`](xyo-client/README.md) (`github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-client`) — XYO Protocol 2.0 Client SDK (depends only on `xyo-protocol`): module interfaces, all 27 canonical `QuerySchemas`, `StaticModuleResolver`, HTTP `NodeClient` (`[QueryBoundWitness, payloads]`) with redacted `APIConfig.String()`, `RemoteModule`, `ArchivistWrapper` (all 8 queries: `get`, `insert`, `delete`, `all`, `clear`, `next`, `commit`, `snapshot`), `MemoryArchivist`, Witnesses (`BasicWitness`, `EventWitness`, `TimestampWitness`), and `XyoPanel`.
- [`xl1-protocol`](xl1-protocol/README.md) (`github.com/XYOracleNetwork/sdk-xyo-client-go/xl1-protocol`) — XL1 Chain Protocol (depends only on `xyo-protocol`): all 7 `big.Int`-backed denominations (`AttoXL1`..`XL1`), `XL1Amount` & `ShiftedBigInt` formatting, `BlockBoundWitness`/`HydratedBlock`, `TransactionBoundWitness`/`HydratedTransaction`/`TransactionBuilder` (bare-hex normalized fees, `MaxTransactionDuration`, overflow guards & auto `elevate|<hash>` scripts), elevatable payloads (`TimePayload`, `TransferPayload`, `ChainStakeIntentPayload`, `HashPayload`, `StepCompletePayload`), wrappers, modular `BlockValidator`/`TransactionValidator`/`SignerValidator` validation, JSON-RPC 2.0 `HTTPRPCTransport`, the 78 compatibility RPC methods across viewers & runners, `XyoViewer` facade, and hardened server-side `RPCEngine` (error redaction by default, body-size & batch caps, strict JSON-RPC `id` checks).

## Installation

Install the specific module(s) you need:

```sh
go get github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol
go get github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-client
go get github.com/XYOracleNetwork/sdk-xyo-client-go/xl1-protocol
```

## Quick Start

### Accounts, HD Wallets, ES256K JWT & Post-Quantum ML-DSA-65

```go
package main

import (
	"fmt"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
)

func main() {
	// Classical secp256k1 HD wallet (default path: m/44'/60'/0'/0/0)
	wallet, _ := account.WalletFromMnemonic(
		"later puppy sound rebuild rebuild noise ozone amazing hope broccoli crystal grief",
		account.DefaultDerivationPath,
	)
	fmt.Println("Legacy address:", wallet.Address())

	// Issue and verify an ES256K XYO JWT (detached signature; never mutates previous_hash)
	jwtRes, _ := wallet.SignJWT(account.SignJWTOptions{Audience: "https://api.archivist.xyo.network"})
	verified, _ := account.VerifyJWT(jwtRes.Token, account.VerifyJWTOptions{Audience: "https://api.archivist.xyo.network"})
	fmt.Println("JWT valid:     ", verified.OK)

	// Post-Quantum ML-DSA-65 (FIPS 204) HD wallet via BIP-85 (qm65 Bech32m)
	qWallet, _ := account.QuantWalletFromMnemonic(
		"later puppy sound rebuild rebuild noise ozone amazing hope broccoli crystal grief",
		"",
	)
	fmt.Println("Quant address: ", qWallet.Address())
}
```

### Payloads & BoundWitnesses

```go
import (
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
)

acct, _ := account.RandomAccount()

bw, payloads, err := boundwitness.NewBuilder().
	Signer(acct).
	Payload(payload.NewIdPayload("hello-xyo")).
	Build()
if err != nil {
	panic(err)
}
if errs := boundwitness.ValidateBoundWitness(bw); len(errs) != 0 {
	panic(errs[0])
}
_ = payloads
```

### NodeClient, ArchivistWrapper & XyoPanel

```go
import (
	"context"

	xyoclient "github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-client"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
)

ctx := context.Background()
acct, _ := account.RandomAccount()

archivist, _ := xyoclient.NewArchivistClient(xyoclient.APIConfig{
	Domain: "https://beta.api.archivist.xyo.network",
	Module: "Archivist",
}, acct)

basicWitness := xyoclient.NewBasicWitness(nil, func(ctx context.Context, _ ...any) ([]any, error) {
	return []any{payload.NewIdPayload("sensor-reading-1")}, nil
})

panel, _ := xyoclient.NewPanel(acct, []xyoclient.ArchivistInstance{archivist}, basicWitness)
result, err := panel.ReportQuery(ctx)
```

### XL1 Chain Protocol (Amounts, Transactions & JSON-RPC)

```go
import (
	"context"
	"fmt"
	"math/big"

	xl1protocol "github.com/XYOracleNetwork/sdk-xyo-client-go/xl1-protocol"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
)

ctx := context.Background()
viewer, _ := xl1protocol.NewXyoViewerHTTP("https://rpc.xl1.xyo.network")

head, _ := viewer.CurrentBlock(ctx)
fmt.Println("Head block:", head.BoundWitness.Block)

sender, _ := account.RandomAccount()
tx, _ := xl1protocol.NewTransactionBuilder().
	Chain(head.BoundWitness.Chain).
	Fees(xl1protocol.DefaultTransactionFees()).
	Range(head.BoundWitness.BlockNumber(), head.BoundWitness.BlockNumber()+100).
	Payload(xl1protocol.NewTransferPayload(sender.Address(), map[string]string{
		"5e7a847447e7fec41011ae7d32d768f86605ba03": xl1protocol.AmountFromXL1(big.NewInt(1)).Atto().BareHex(),
	}, nil)).
	Signer(sender).
	Build()

hashes, _ := viewer.SubmitTransactions(ctx, []xl1protocol.HydratedTransaction{*tx})
fmt.Println("Submitted tx:", hashes)
```

## Shared Test Vectors

The [registry](https://vectors.protocol.xyo.network/) distinguishes client compatibility catalogs from JavaScript schema exports. Check endpoint support before using extensions or legacy aliases. Qualified account balance strings use hexadecimal even when they contain only digits. For example, `"10"` on the wire means 16 atto. Standalone amount strings still use decimal unless explicitly prefixed.

Shared cross-SDK test vectors live in [`web-vectors.protocol-astro`](https://github.com/XYOracleNetwork/web-vectors.protocol-astro) (published at `https://vectors.protocol.xyo.network` and `https://vectors.protocol.xl1.network`), grouped into `xyo-protocol`, `xl1-protocol`, `xyo-client`, and `xl1-client` with SHA-256 manifests plus the unified `compat/jsCompatVectors.json` bundle.

Tests automatically fetch and SHA-256 verify vectors from `https://vectors.protocol.xyo.network/vectors` into the untracked local cache folder `.cache/test-vectors/` (gitignored), refreshing automatically whenever the remote `manifest.json` changes and falling back gracefully to an already-verified local cache when offline.

You can also pre-fetch or override the vector source explicitly:

```sh
# Pre-fetch and SHA-256 verify into .cache/test-vectors/
go run ./cmd/fetch-test-vectors

# Force a fresh download during tests
XYO_TEST_VECTORS_REFRESH=1 go test ./...

# Point tests at a custom registry URL or local directory (no network)
XYO_TEST_VECTORS_URL=https://vectors.protocol.xyo.network/vectors go test ./...
XYO_TEST_VECTORS_DIR=/path/to/vectors go test ./...
```

## Building & Testing

```sh
# Format and vet all workspace modules
gofmt -l .
go vet ./xyo-protocol/... ./xyo-client/... ./xl1-protocol/... ./integration/... ./cmd/fetch-test-vectors/...

# Test each module standalone without go.work
(cd xyo-protocol && GOWORK=off go test -race ./...)
(cd xyo-client && GOWORK=off go test -race ./...)
(cd xl1-protocol && GOWORK=off go test -race ./...)
(cd integration && GOWORK=off go test -race ./...)

# Dual-algorithm test matrix + merged statement coverage (>=95% gate)
rm -rf coverage && mkdir -p coverage/secp256k1 coverage/ml-dsa-65 coverage/merged
COVERPKG="github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account,github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload,github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness,github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-client,github.com/XYOracleNetwork/sdk-xyo-client-go/xl1-protocol"

XYO_TEST_ACCOUNT_ALGORITHM=secp256k1 go test -race -covermode=atomic -coverpkg="$COVERPKG" \
  ./xyo-protocol/account ./xyo-protocol/payload ./xyo-protocol/boundwitness ./xyo-client ./xl1-protocol ./integration/... \
  -args -test.gocoverdir="$PWD/coverage/secp256k1"

XYO_TEST_ACCOUNT_ALGORITHM=ml-dsa-65 go test -race -covermode=atomic -coverpkg="$COVERPKG" \
  ./xyo-protocol/account ./xyo-protocol/payload ./xyo-protocol/boundwitness ./xyo-client ./xl1-protocol ./integration/... \
  -args -test.gocoverdir="$PWD/coverage/ml-dsa-65"

go tool covdata merge -i=coverage/secp256k1,coverage/ml-dsa-65 -o=coverage/merged
go tool covdata percent -i=coverage/merged
```

## Maintainers

- [Arie Trouw](https://arietrouw.com/)

## License

See the [LICENSE](LICENSE) file for license details (`LGPL-3.0-only`).

## Credits

[Made with 🔥 and ❄️ by XYO Foundation](https://xyo.network)

[go-ci]: https://github.com/XYOracleNetwork/sdk-xyo-client-go/actions/workflows/go.yml/badge.svg
[go-ci-link]: https://github.com/XYOracleNetwork/sdk-xyo-client-go/actions/workflows/go.yml
[logo]: https://cdn.xy.company/img/brand/XYO_full_colored.png
