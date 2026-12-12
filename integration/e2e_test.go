package integration_test

import (
	"context"
	"encoding/json"
	"math/big"
	"testing"

	xl1protocol "github.com/XYOracleNetwork/sdk-xyo-client-go/xl1-protocol"
	xyoclient "github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-client"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/boundwitness"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/payload"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

// TestEndToEndCrossModuleFlow exercises xyo-protocol + xyo-client + xl1-protocol together,
// including hybrid classical + post-quantum signing and dual-algorithm active-mode signers.
func TestEndToEndCrossModuleFlow(t *testing.T) {
	ctx := context.Background()
	mnemonic := "later puppy sound rebuild rebuild noise ozone amazing hope broccoli crystal grief"

	classical, err := account.WalletFromMnemonic(mnemonic, account.DefaultDerivationPath)
	if err != nil {
		t.Fatal(err)
	}
	quant, err := account.QuantWalletFromMnemonic(mnemonic, account.Bip85DefaultQuantPath)
	if err != nil {
		t.Fatal(err)
	}
	activeSigner, err := xyotest.RandomAccount()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Observe payloads via XyoPanel into MemoryArchivist using the active test algorithm
	mem, err := xyoclient.NewMemoryArchivist(activeSigner)
	if err != nil {
		t.Fatal(err)
	}
	wit := xyoclient.NewBasicWitness(quant, func(_ context.Context, _ ...any) ([]any, error) {
		return []any{payload.NewIdPayload("e2e-flow")}, nil
	})
	panel, err := xyoclient.NewPanel(activeSigner, []xyoclient.ArchivistInstance{mem}, wit)
	if err != nil {
		t.Fatal(err)
	}
	panelRes, err := panel.ReportQuery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if errs := boundwitness.ValidateBoundWitness(panelRes.BoundWitness); len(errs) != 0 {
		t.Fatalf("panel BoundWitness invalid: %v", errs)
	}

	// 2. Build hybrid classical + ML-DSA-65 XL1 transfer transaction and submit over RPCEngine
	transfer := xl1protocol.NewTransferPayload(
		classical.Address(),
		map[string]string{quant.Address(): xl1protocol.AmountFromXL1(big.NewInt(2)).Atto().BareHex()},
		nil,
	)
	tx, err := xl1protocol.NewTransactionBuilder().
		Chain("c5fe2e6f6841cbab12d8c0618be2df8c6156cc44").
		Fees(xl1protocol.DefaultTransactionFees()).
		Range(10, 100).
		Payload(transfer).
		Signers(classical, quant).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	if errs := xl1protocol.ValidateTransaction(tx); len(errs) != 0 {
		t.Fatalf("ValidateTransaction failed: %v", errs)
	}

	engine := xl1protocol.NewRPCEngine()
	engine.Register(xl1protocol.RPCMethodMempoolRunnerSubmitTransactions, func(_ context.Context, params []json.RawMessage) (any, error) {
		var txs []xl1protocol.HydratedTransaction
		if err := json.Unmarshal(params[0], &txs); err != nil {
			return nil, err
		}
		for i := range txs {
			if errs := xl1protocol.ValidateTransaction(&txs[i]); len(errs) != 0 {
				return nil, &xl1protocol.JSONRPCError{Code: xl1protocol.RPCErrInvalidParams, Message: errs[0].Error()}
			}
		}
		return []string{txs[0].Hash}, nil
	})

	viewer, err := xl1protocol.NewXyoViewerHTTP(
		"https://e2e.local/rpc",
		xl1protocol.WithRPCHTTPClient(xyotest.NewHandlerHTTPClient(engine)),
	)
	if err != nil {
		t.Fatal(err)
	}
	hashes, err := viewer.SubmitTransactions(ctx, []xl1protocol.HydratedTransaction{*tx})
	if err != nil || len(hashes) != 1 || hashes[0] != tx.Hash {
		t.Fatalf("SubmitTransactions: hashes=%v err=%v", hashes, err)
	}
}
