# xyo-client

Pure-Go Client SDK module for **XYO Protocol 2.0**, mirroring [`sdk-xyo-client-js`](https://github.com/XYOracleNetwork/sdk-xyo-client-js).

Depends strictly one-way on `xyo-protocol` (zero dependency on `xl1-protocol`, pure Go stdlib `net/http`).

## Components

- Module interfaces, 27 `QuerySchemas`, `StaticModuleResolver`, `ModuleTypeChecks`, configs & manifests (`module.go`).
- `APIConfig` (with redacted token `String()`), HTTP `NodeClient`, `RemoteModule` (`node.go`).
- All 8 Archivist query payloads, `ArchivistWrapper`, and concurrency-safe `MemoryArchivist` with root-vs-dataHash alias preservation (`archivist.go`).
- Witnesses: `BasicWitness`, `EventWitness`, `TimestampWitness` (`witness.go`).
- `XyoPanel` (`panel.go`).
