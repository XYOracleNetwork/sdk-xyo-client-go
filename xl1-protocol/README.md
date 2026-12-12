# xl1-protocol

Pure-Go module for the **XL1 Chain Protocol**, mirroring [`xl1-protocol`](https://github.com/XYOracleNetwork/xl1-protocol).

Depends strictly one-way on `xyo-protocol` (zero dependency on `xyo-client`) and is structured so it can be extracted cleanly into its own standalone repository (`xl1-protocol-go`).

## Components

- Arbitrary-precision denominations (`AttoXL1`..`XL1`), `ShiftedBigInt`, and `XL1Amount` (`denominations.go`, `amount.go`).
- `BlockBoundWitness`, `HydratedBlock`, `TransactionBoundWitness`, `HydratedTransaction`, `TransactionBuilder`, elevatable payloads, and wrappers (`block.go`, `transaction.go`, `payloads.go`, `types.go`, `wrappers.go`).
- Structured `ValidationError`, modular block & transaction validators, transfer `SignerValidator` authorization, and elevated script verification (`validation.go`).
- Full JSON-RPC 2.0 client & hardened server stack: `HTTPRPCTransport`, all XL1 viewers & runners, `XyoViewer` facade, and `RPCEngine` / `RPCConnection` (`rpc_*.go`).
