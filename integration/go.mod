module github.com/XYOracleNetwork/sdk-xyo-client-go/integration

go 1.27.4

require (
	github.com/XYOracleNetwork/sdk-xyo-client-go/xl1-protocol v0.0.0
	github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-client v0.0.0
	github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol v0.0.0
)

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/tyler-smith/go-bip39 v1.1.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace (
	github.com/XYOracleNetwork/sdk-xyo-client-go/xl1-protocol => ../xl1-protocol
	github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-client => ../xyo-client
	github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol => ../xyo-protocol
)
