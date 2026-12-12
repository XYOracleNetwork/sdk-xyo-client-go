package account_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/account"
	"github.com/XYOracleNetwork/sdk-xyo-client-go/xyo-protocol/xyotest"
)

func TestSharedAccountWalletAndPostQuantumVectors(t *testing.T) {
	// 1. xyo-protocol/accounts.json (Yellow Paper §8.1.1 & §8.1.3)
	var acctDoc struct {
		YP811 struct {
			PrivateKey            string `json:"private_key"`
			PublicKeyUncompressed string `json:"public_key_uncompressed"`
			Address               string `json:"address"`
		} `json:"yellow_paper_8_1_1"`
		YP813 []struct {
			MessageHash string `json:"message_hash"`
			Signature   string `json:"signature"`
			Address     string `json:"address"`
		} `json:"yellow_paper_8_1_3_verify"`
	}
	if err := xyotest.LoadVectorFile("xyo-protocol", "accounts.json", &acctDoc); err != nil {
		t.Fatal(err)
	}
	ypAcct, err := account.AccountFromPrivateKeyHex(acctDoc.YP811.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if ypAcct.Address() != acctDoc.YP811.Address || ypAcct.PublicKeyUncompressedHex() != acctDoc.YP811.PublicKeyUncompressed {
		t.Fatalf("YP 8.1.1 mismatch: addr=%s", ypAcct.Address())
	}
	for i, tc := range acctDoc.YP813 {
		if !account.VerifySignatureHex(tc.Address, tc.MessageHash, tc.Signature) {
			t.Errorf("YP 8.1.3[%d] verification failed", i)
		}
	}

	// 2. xyo-protocol/wallets.json (BIP-32 Test Vector 1 + parent fingerprints + rejected xpub + compressed key)
	var walletDoc struct {
		CompressedKey struct {
			Mnemonic                      string `json:"mnemonic"`
			Path                          string `json:"path"`
			PrivateKey                    string `json:"private_key"`
			PublicKeyCompressed           string `json:"public_key_compressed"`
			PublicKeyUncompressedPrefixed string `json:"public_key_uncompressed_prefixed"`
			Address                       string `json:"address"`
		} `json:"compressed_key_vector"`
		BIP32TV1 struct {
			SeedHex     string `json:"seed_hex"`
			Derivations []struct {
				Path string `json:"path"`
				Xprv string `json:"xprv"`
			} `json:"derivations"`
			RejectedXpub string `json:"rejected_xpub"`
		} `json:"bip32_test_vector_1"`
	}
	if err := xyotest.LoadVectorFile("xyo-protocol", "wallets.json", &walletDoc); err != nil {
		t.Fatal(err)
	}

	cw, err := account.WalletFromMnemonic(walletDoc.CompressedKey.Mnemonic, walletDoc.CompressedKey.Path)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(cw.PublicKey()) != walletDoc.CompressedKey.PublicKeyCompressed {
		t.Errorf("compressed pubkey mismatch: got %x", cw.PublicKey())
	}
	if "04"+cw.PublicKeyUncompressedHex() != walletDoc.CompressedKey.PublicKeyUncompressedPrefixed {
		t.Errorf("uncompressed prefixed pubkey mismatch")
	}

	seed, _ := hex.DecodeString(walletDoc.BIP32TV1.SeedHex)
	master, err := account.NewMasterKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(master.String(), "<redacted>") || strings.Contains(master.String(), hex.EncodeToString(master.Key)) {
		t.Fatalf("ExtendedKey.String() must redact private material: %s", master.String())
	}
	var nilEK *account.ExtendedKey
	if nilEK.String() != "<nil>" || nilEK.Clone() != nil {
		t.Fatal("nil ExtendedKey String/Clone mismatch")
	}
	for _, tc := range walletDoc.BIP32TV1.Derivations {
		k, err := master.DerivePath(tc.Path)
		if err != nil {
			t.Fatalf("DerivePath(%s): %v", tc.Path, err)
		}
		if got := k.Serialize(); got != tc.Xprv {
			t.Errorf("BIP-32 TV1 %s:\n got  %s\n want %s", tc.Path, got, tc.Xprv)
		}
		parsed, err := account.ParseExtendedKey(tc.Xprv)
		if err != nil {
			t.Fatalf("ParseExtendedKey(%s): %v", tc.Path, err)
		}
		if parsed.Serialize() != tc.Xprv {
			t.Errorf("round-trip xprv mismatch for %s", tc.Path)
		}
	}
	if _, err := account.ParseExtendedKey(walletDoc.BIP32TV1.RejectedXpub); err == nil {
		t.Fatal("expected xpub to be rejected by ParseExtendedKey")
	}

	// 3. xyo-protocol/post-quantum.json (ACVP + Bech32m + BIP-85 + QuantHDWallet)
	var pqDoc struct {
		Bech32m struct {
			HRP        string `json:"hrp"`
			PayloadHex string `json:"payload_hex"`
			Encoded    string `json:"encoded"`
		} `json:"bech32m_quant_address"`
		ACVP struct {
			SeedHex          string `json:"seed_hex"`
			PublicKeyLength  int    `json:"public_key_length"`
			SignatureLength  int    `json:"signature_length"`
			BundleLength     int    `json:"bundle_length"`
			PublicKeySHA256  string `json:"public_key_sha256"`
			PublicKeyFirst32 string `json:"public_key_first_32_hex"`
			PublicKeyLast32  string `json:"public_key_last_32_hex"`
			Address          string `json:"address"`
		} `json:"ml_dsa_65_acvp_keygen"`
		BIP85 struct {
			MasterXprv string `json:"master_xprv"`
			Cases      []struct {
				Path              string `json:"path"`
				DerivedPrivateKey string `json:"derived_private_key"`
				Entropy32Hex      string `json:"entropy_32_hex"`
			} `json:"cases"`
		} `json:"bip85_spec_vectors"`
		QuantWallets struct {
			Mnemonic string `json:"mnemonic"`
			Cases    []struct {
				Path    string `json:"path"`
				Address string `json:"address"`
			} `json:"cases"`
		} `json:"quant_hd_wallet_derivations"`
	}
	if err := xyotest.LoadVectorFile("xyo-protocol", "post-quantum.json", &pqDoc); err != nil {
		t.Fatal(err)
	}
	b32Bytes, _ := hex.DecodeString(pqDoc.Bech32m.PayloadHex)
	enc, err := account.EncodeQuantAddress(pqDoc.Bech32m.HRP, b32Bytes)
	if err != nil || enc != pqDoc.Bech32m.Encoded {
		t.Fatalf("Bech32m vector: got %s err=%v want %s", enc, err, pqDoc.Bech32m.Encoded)
	}
	qa, err := account.QuantAccountFromSeedHex(pqDoc.ACVP.SeedHex)
	if err != nil {
		t.Fatal(err)
	}
	if qa.Address() != pqDoc.ACVP.Address || len(qa.PublicKey()) != pqDoc.ACVP.PublicKeyLength {
		t.Fatalf("ACVP mismatch: addr=%s pkLen=%d", qa.Address(), len(qa.PublicKey()))
	}
	publicKeyHash := sha256.Sum256(qa.PublicKey())
	if hex.EncodeToString(publicKeyHash[:]) != pqDoc.ACVP.PublicKeySHA256 {
		t.Fatal("ACVP public key SHA-256 mismatch")
	}
	if hex.EncodeToString(qa.PublicKey()[:32]) != pqDoc.ACVP.PublicKeyFirst32 ||
		hex.EncodeToString(qa.PublicKey()[len(qa.PublicKey())-32:]) != pqDoc.ACVP.PublicKeyLast32 {
		t.Fatal("ACVP pubkey prefix/suffix mismatch")
	}

	b85Master, err := account.ParseExtendedKey(pqDoc.BIP85.MasterXprv)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range pqDoc.BIP85.Cases {
		ent, err := account.Bip85DeriveEntropy(b85Master, tc.Path, 32)
		if err != nil {
			t.Fatalf("Bip85DeriveEntropy(%s): %v", tc.Path, err)
		}
		if hex.EncodeToString(ent) != tc.Entropy32Hex {
			t.Errorf("BIP-85 %s entropy mismatch: got %x want %s", tc.Path, ent, tc.Entropy32Hex)
		}
	}
	for _, tc := range pqDoc.QuantWallets.Cases {
		qw, err := account.QuantWalletFromMnemonic(pqDoc.QuantWallets.Mnemonic, tc.Path)
		if err != nil {
			t.Fatalf("QuantWalletFromMnemonic(%s): %v", tc.Path, err)
		}
		if qw.Address() != tc.Address {
			t.Errorf("QuantHDWallet %s: got %s want %s", tc.Path, qw.Address(), tc.Address)
		}
	}
}

type failingPreviousHashStore struct {
	getErr    error
	setErr    error
	casErr    error
	removeErr error
}

func (f *failingPreviousHashStore) GetItem(string) (string, bool, error) {
	return "", false, f.getErr
}
func (f *failingPreviousHashStore) SetItem(string, string) error { return f.setErr }
func (f *failingPreviousHashStore) SetItemIfMatch(string, *string, string) (bool, error) {
	return false, f.casErr
}
func (f *failingPreviousHashStore) RemoveItem(string) error { return f.removeErr }

func TestAccountAddressBech32mBIP32BIP85AndStoresFullBranches(t *testing.T) {
	// Secp256k1Account constructors, getters, rollback, LoadPreviousHash, SignDetached, errors
	h1 := bytes.Repeat([]byte{0x11}, 32)
	h2 := bytes.Repeat([]byte{0x22}, 32)
	h1Hex := hex.EncodeToString(h1)

	store := account.NewMemoryPreviousHashStore()
	a, err := account.RandomAccount(account.WithPreviousHash(h1), account.WithPreviousHashStore(store), nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Algorithm() != account.AlgorithmSecp256k1 || len(a.AddressBytes()) != 20 || len(a.PublicKeyUncompressed()) != 64 || len(a.PrivateKey()) != 32 || len(a.PrivateKeyHex()) != 64 {
		t.Fatal("Secp256k1Account getter mismatch")
	}
	if !bytes.Equal(a.PreviousHash(), h1) || *a.PreviousHashHex() != h1Hex {
		t.Fatal("initial WithPreviousHash mismatch")
	}
	if _, err := a.Sign(h2); err != nil {
		t.Fatal(err)
	}
	// Rollback mismatch is no-op
	if err := a.RollbackPreviousHash(h1, nil); err != nil {
		t.Fatal(err)
	}
	// Rollback back to h1, then back to nil
	if err := a.RollbackPreviousHash(h2, h1); err != nil || !bytes.Equal(a.PreviousHash(), h1) {
		t.Fatalf("rollback to h1 failed: err=%v prev=%x", err, a.PreviousHash())
	}
	if err := a.RollbackPreviousHash(h1, nil); err != nil || a.PreviousHash() != nil {
		t.Fatalf("rollback to nil failed: err=%v prev=%x", err, a.PreviousHash())
	}
	// LoadPreviousHash explicit & from store & invalid length
	if err := a.LoadPreviousHash(h1); err != nil || !bytes.Equal(a.PreviousHash(), h1) {
		t.Fatalf("LoadPreviousHash explicit: %v", err)
	}
	if err := a.LoadPreviousHash([]byte{1, 2}); err == nil {
		t.Fatal("short explicit previous hash must fail")
	}
	aFromStore, err := account.AccountFromPrivateKey(a.PrivateKey(), account.WithPreviousHashStore(store))
	if err != nil || !bytes.Equal(aFromStore.PreviousHash(), h1) {
		t.Fatalf("load from store on init failed: err=%v", err)
	}
	if err := aFromStore.LoadPreviousHash(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Sign([]byte{1, 2}); err == nil {
		t.Fatal("short hash Sign must fail")
	}
	if _, err := a.SignDetached([]byte{1, 2}); err == nil {
		t.Fatal("short hash SignDetached must fail")
	}
	if sig, err := a.SignDetached(h2); err != nil || !a.Verify(h2, sig) || !bytes.Equal(a.PreviousHash(), h1) {
		t.Fatalf("SignDetached mismatch: err=%v", err)
	}

	// Account error branches
	if _, err := account.AccountFromPrivateKey([]byte{1}); err == nil {
		t.Fatal("short privkey must fail")
	}
	if _, err := account.AccountFromPrivateKey(make([]byte, 32)); err == nil {
		t.Fatal("zero privkey must fail")
	}
	if _, err := account.AccountFromPrivateKeyHex("zzzz"); err == nil {
		t.Fatal("invalid hex privkey must fail")
	}
	if _, err := account.AccountFromPrivateKeyHex("0102"); err == nil {
		t.Fatal("short hex privkey must fail")
	}
	if _, err := account.RandomAccount(account.WithPreviousHashHex("")); err != nil {
		t.Fatal("empty previous hash hex should be ignored")
	}
	if _, err := account.RandomAccount(account.WithPreviousHashHex("zz")); err == nil {
		t.Fatal("invalid previous hash hex must fail")
	}
	if _, err := account.RandomAccount(account.WithPreviousHash([]byte{1, 2})); err == nil {
		t.Fatal("wrong length previous hash must fail")
	}
	badStore := account.NewMemoryPreviousHashStore()
	_ = badStore.SetItem(a.Address(), "deadbeef")
	if _, err := account.AccountFromPrivateKey(a.PrivateKey(), account.WithPreviousHashStore(badStore)); err == nil {
		t.Fatal("corrupt stored previous hash must fail init")
	}
	if err := a.LoadPreviousHash(nil); err != nil {
		t.Fatal(err)
	}
	failStore := &failingPreviousHashStore{getErr: errors.New("get fail"), setErr: errors.New("set fail"), casErr: errors.New("cas fail"), removeErr: errors.New("rm fail")}
	if _, err := account.RandomAccount(account.WithPreviousHashStore(failStore)); err == nil {
		t.Fatal("store getErr must fail init")
	}
	if _, err := account.RandomAccount(account.WithPreviousHash(h1), account.WithPreviousHashStore(failStore)); err == nil {
		t.Fatal("store setErr must fail init")
	}

	// QuantAccount full branches: Seed, PublicKeyUncompressed, KeccakBytes, LoadPreviousHash, RollbackPreviousHash, SignDetached, SignRaw, Verify
	qStore := account.NewMemoryPreviousHashStore()
	qa, err := account.RandomQuantAccount(account.WithPreviousHash(h1), account.WithPreviousHashStore(qStore))
	if err != nil {
		t.Fatal(err)
	}
	if qa.Algorithm() != account.AlgorithmMLDSA65 || len(qa.Seed()) != 32 || len(qa.AddressBytes()) != 20 || len(qa.PublicKeyUncompressed()) != account.MLDSA65PublicKeySize || len(qa.KeccakBytes()) != 32 {
		t.Fatal("QuantAccount getter mismatch")
	}
	if _, err := qa.Sign(h2); err != nil {
		t.Fatal(err)
	}
	if err := qa.RollbackPreviousHash(h1, nil); err != nil {
		t.Fatal(err)
	}
	if err := qa.RollbackPreviousHash(h2, h1); err != nil || !bytes.Equal(qa.PreviousHash(), h1) {
		t.Fatal("QuantAccount rollback to h1 failed")
	}
	if err := qa.RollbackPreviousHash(h1, nil); err != nil || qa.PreviousHash() != nil {
		t.Fatal("QuantAccount rollback to nil failed")
	}
	if err := qa.LoadPreviousHash(h1); err != nil || *qa.PreviousHashHex() != h1Hex {
		t.Fatal("QuantAccount LoadPreviousHash explicit failed")
	}
	if err := qa.LoadPreviousHash([]byte{1}); err == nil {
		t.Fatal("short LoadPreviousHash must fail")
	}
	qaReload, err := account.QuantAccountFromSeed(qa.Seed(), account.WithPreviousHashStore(qStore))
	if err != nil || !bytes.Equal(qaReload.PreviousHash(), h1) {
		t.Fatal("QuantAccount reload from store failed")
	}
	if err := qaReload.LoadPreviousHash(nil); err != nil {
		t.Fatal(err)
	}
	if detBundle, err := qa.SignDetached(h2); err != nil || !qa.Verify(h2, detBundle) {
		t.Fatal("QuantAccount SignDetached failed")
	}
	if rawSig, err := qa.SignRaw(h2); err != nil || !qa.Verify(h2, rawSig) || qa.Verify(h2, []byte{1, 2, 3}) {
		t.Fatal("QuantAccount SignRaw / Verify failed")
	}
	if _, err := qa.Sign([]byte{1}); err == nil {
		t.Fatal("QuantAccount short hash must fail")
	}
	if _, err := account.QuantAccountFromSeed([]byte{1}); err == nil {
		t.Fatal("QuantAccount short seed must fail")
	}
	if _, err := account.QuantAccountFromSeedHex("short"); err == nil {
		t.Fatal("QuantAccount short seed hex must fail")
	}
	if _, err := account.QuantAccountFromSeedHex(strings.Repeat("z", 64)); err == nil {
		t.Fatal("QuantAccount bad seed hex must fail")
	}
	if _, err := account.RandomQuantAccount(account.WithPreviousHashHex("zz")); err == nil {
		t.Fatal("QuantAccount bad init opt must fail")
	}
	if _, err := account.RandomQuantAccount(account.WithPreviousHash([]byte{1})); err == nil {
		t.Fatal("QuantAccount bad prev hash len must fail")
	}
	if _, err := account.RandomQuantAccount(account.WithPreviousHashStore(failStore)); err == nil {
		t.Fatal("QuantAccount store getErr must fail")
	}
	if _, err := account.RandomQuantAccount(account.WithPreviousHash(h1), account.WithPreviousHashStore(failStore)); err == nil {
		t.Fatal("QuantAccount store setErr must fail")
	}
	badQStore := account.NewMemoryPreviousHashStore()
	_ = badQStore.SetItem(qa.Address(), "dead")
	if _, err := account.QuantAccountFromSeed(qa.Seed(), account.WithPreviousHashStore(badQStore)); err == nil {
		t.Fatal("QuantAccount corrupt stored hash must fail")
	}
	if _, _, err := account.UnbundleMLDSA65Signature([]byte{1}); err == nil {
		t.Fatal("short bundle must fail")
	}

	// Address & Bech32m & Verify branches
	if _, err := account.EncodeQuantAddress("qm65", []byte{1}); err == nil {
		t.Fatal("wrong length quant payload must fail")
	}
	if account.TryDecodeQuantAddress("QM651QYYQ79SAYS4NYW2QGA892HRRDFCHSLUXLEEE2J") != nil {
		t.Fatal("uppercase quant address must fail")
	}
	if shortEnc, err := account.EncodeBech32m("qm65", []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	} else if _, _, err := account.DecodeQuantAddress(shortEnc); err == nil {
		t.Fatal("non-20-byte decoded quant address must fail")
	}
	if account.IsLegacyAddress("0x" + strings.Repeat("g", 40)) {
		t.Fatal("non-hex legacy address must fail")
	}
	if _, err := account.AlgorithmFromAddress("bad"); err == nil {
		t.Fatal("invalid address AlgorithmFromAddress must fail")
	}
	if _, err := account.AddressBytes("bad"); err == nil {
		t.Fatal("invalid address AddressBytes must fail")
	}
	if norm, err := account.NormalizeAddress("0X" + strings.ToUpper(a.Address())); err != nil || norm != a.Address() {
		t.Fatalf("NormalizeAddress legacy: %q err=%v", norm, err)
	}
	if norm, err := account.NormalizeAddress(qa.Address()); err != nil || norm != qa.Address() {
		t.Fatalf("NormalizeAddress quant: %q err=%v", norm, err)
	}
	if _, err := account.NormalizeAddress("bad"); err == nil {
		t.Fatal("invalid NormalizeAddress must fail")
	}
	if raw, err := account.DecodeHex("0xF"); err != nil || len(raw) != 1 || raw[0] != 0x0f {
		t.Fatalf("odd-length DecodeHex failed: %x err=%v", raw, err)
	}
	if _, err := account.EncodeBech32m("", []byte{1}); err == nil {
		t.Fatal("empty HRP must fail")
	}
	if _, err := account.EncodeBech32m("bad\x01", []byte{1}); err == nil {
		t.Fatal("invalid HRP char must fail")
	}
	if _, err := account.EncodeBech32m("qm65", make([]byte, 80)); err == nil {
		t.Fatal("bech32m >90 chars must fail")
	}
	for _, bad := range []string{"short", strings.Repeat("a", 91), "qm65\x01aaaaaaa", "Qm651qyyq79says4nyw2qga892hrrdfchsluxleee2j", "1aaaaaaaaa", "qm651bbbbbbb", "qm651qyyq79says4nyw2qga892hrrdfchsluxleee2k"} {
		if _, _, err := account.DecodeBech32m(bad); err == nil {
			t.Errorf("DecodeBech32m(%q) expected error", bad)
		}
	}

	// Verify branches
	if account.IsCanonicalSecp256k1Signature([]byte{1}) ||
		account.IsCanonicalSecp256k1Signature(make([]byte, 64)) ||
		account.IsCanonicalSecp256k1Signature(append(bytes.Repeat([]byte{0x01}, 32), make([]byte, 32)...)) {
		t.Fatal("zero r/s must not be canonical")
	}
	if account.VerifySecp256k1Signature([]byte{1}, h1, make([]byte, 64)) {
		t.Fatal("short addr must fail VerifySecp256k1Signature")
	}
	if account.VerifyMLDSA65Bundle([]byte{1}, h1, make([]byte, account.MLDSA65BundleSize)) {
		t.Fatal("short addr must fail VerifyMLDSA65Bundle")
	}
	// Bundle with wrong pubkey hash
	badBundle := make([]byte, account.MLDSA65BundleSize)
	if account.VerifyMLDSA65Bundle(qa.AddressBytes(), h1, badBundle) {
		t.Fatal("mismatched pubkey bundle must fail")
	}
	if account.VerifySignature("bad", h1, make([]byte, 64)) ||
		account.VerifySignatureHex(a.Address(), "zz", "00") ||
		account.VerifySignatureHex(a.Address(), h1Hex, "zz") {
		t.Fatal("invalid VerifySignature/Hex must fail")
	}

	// BIP-32, BIP-85, HDWallet, QuantHDWallet edge branches
	if _, err := account.NewMasterKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("short BIP-32 seed must fail")
	}
	if _, err := account.ParseExtendedKey(""); err == nil {
		t.Fatal("empty xprv must fail")
	}
	if _, err := account.ParseExtendedKey("0OIl"); err == nil {
		t.Fatal("invalid base58 char must fail")
	}
	if _, err := account.ParseExtendedKey("111"); err == nil {
		t.Fatal("short base58check must fail")
	}
	if _, err := account.ParseDerivationPath("m//0"); err == nil {
		t.Fatal("empty segment must fail")
	}
	if _, err := account.ParseDerivationPath("m/abc"); err == nil {
		t.Fatal("non-numeric segment must fail")
	}
	if idx, err := account.ParseDerivationPath("M/0h/1H/2'"); err != nil || len(idx) != 3 {
		t.Fatalf("ParseDerivationPath M/0h/1H/2': %v %v", idx, err)
	}
	deepKey, _ := account.NewMasterKey(bytes.Repeat([]byte{0x05}, 32))
	deepKey.Depth = 255
	if _, err := deepKey.DeriveChild(0); err == nil {
		t.Fatal("depth 255 DeriveChild must fail")
	}
	if _, err := account.Bip85EntropyFromKey([]byte{1}, 32); err == nil {
		t.Fatal("short key Bip85EntropyFromKey must fail")
	}
	if _, err := account.Bip85EntropyFromKey(bytes.Repeat([]byte{1}, 32), 0); err == nil {
		t.Fatal("0 length Bip85EntropyFromKey must fail")
	}
	if _, err := account.Bip85DeriveEntropy(nil, "m/83696968'/0'/0'", 32); err == nil {
		t.Fatal("nil master Bip85DeriveEntropy must fail")
	}
	if account.Bip85DefaultLeafTail(3) != "83696968'/128169'/32'/3'" {
		t.Fatal("Bip85DefaultLeafTail mismatch")
	}
	if !account.IsBip85AbsolutePath("M/83696968'/0'") || account.IsBip85AbsolutePath("m/44'/60'") {
		t.Fatal("IsBip85AbsolutePath mismatch")
	}

	// HDWallet & QuantHDWallet constructors and relative/absolute DerivePath branches
	mn, err := account.GenerateMnemonic(0)
	if err != nil || !account.IsValidMnemonic(mn) {
		t.Fatalf("GenerateMnemonic(0): %v", err)
	}
	if _, err := account.GenerateMnemonic(7); err == nil {
		t.Fatal("invalid mnemonic bitSize must fail")
	}
	if _, err := account.WalletFromMnemonic("not a mnemonic", ""); err == nil {
		t.Fatal("invalid mnemonic must fail")
	}
	if _, err := account.WalletFromExtendedKey(nil); err == nil {
		t.Fatal("nil extended key must fail")
	}
	if _, err := account.WalletFromExtendedKeyString("bad"); err == nil {
		t.Fatal("bad xprv string must fail")
	}
	if _, err := account.WalletFromSeedHex("zz"); err == nil {
		t.Fatal("bad seed hex must fail")
	}
	wSeed, err := account.WalletFromSeedHex(hex.EncodeToString(bytes.Repeat([]byte{0x09}, 32)))
	if err != nil || wSeed.Path() != "m" || wSeed.ExtendedKey() == nil {
		t.Fatalf("WalletFromSeedHex: %v", err)
	}
	wSame, err := wSeed.DerivePath("m")
	if err != nil || wSame.Address() != wSeed.Address() {
		t.Fatal("DerivePath('m') mismatch")
	}
	wChild, err := wSeed.DerivePath("44'/60'")
	if err != nil || wChild.Path() != "m/44'/60'" {
		t.Fatalf("relative DerivePath: %v %s", err, wChild.Path())
	}
	if _, err := wChild.DerivePath("m/44'/60'/0'"); err != nil {
		t.Fatalf("extending absolute DerivePath: %v", err)
	}
	if _, err := wChild.DerivePath("m/44'/0'/0'"); err != nil {
		t.Fatalf("sibling absolute via master DerivePath: %v", err)
	}
	nonRootW, err := account.WalletFromExtendedKey(wChild.ExtendedKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nonRootW.DerivePath("m/44'/60'/0'"); err == nil {
		t.Fatal("absolute path on non-root wallet without master must fail")
	}
	if _, err := nonRootW.DerivePath("0/1"); err != nil {
		t.Fatalf("relative path on non-root wallet failed: %v", err)
	}

	if _, err := account.QuantWalletFromMnemonic("bad phrase", ""); err == nil {
		t.Fatal("bad quant mnemonic must fail")
	}
	if _, err := account.QuantWalletFromExtendedKey(nil); err == nil {
		t.Fatal("nil quant extended key must fail")
	}
	if _, err := account.QuantWalletFromExtendedKeyString("bad"); err == nil {
		t.Fatal("bad quant xprv must fail")
	}
	if _, err := account.QuantWalletFromSeedHex("zz"); err == nil {
		t.Fatal("bad quant seed hex must fail")
	}
	qwSeed, err := account.QuantWalletFromSeedHex(hex.EncodeToString(bytes.Repeat([]byte{0x0a}, 32)))
	if err != nil || qwSeed.Path() != "m" || qwSeed.ExtendedKey() == nil {
		t.Fatalf("QuantWalletFromSeedHex: %v", err)
	}
	if qSame, err := qwSeed.DerivePath("m"); err != nil || qSame.Address() != qwSeed.Address() {
		t.Fatal("QuantHDWallet DerivePath('m') mismatch")
	}
	qSub, err := qwSeed.DerivePath("44'/60'")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := qSub.DerivePath("m/44'/60'/0'"); err != nil {
		t.Fatal(err)
	}
	if _, err := qSub.DerivePath("m/44'/0'/0'"); err != nil {
		t.Fatal(err)
	}
	if _, err := qSub.DerivePath("m/83696968'/128169'/32'/0'"); err != nil {
		t.Fatal(err)
	}
	nonRootQ, err := account.QuantWalletFromExtendedKey(qSub.ExtendedKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nonRootQ.DerivePath("m/83696968'/128169'/32'/0'"); err == nil {
		t.Fatal("BIP-85 abs path on non-root quant wallet must fail")
	}
	if _, err := nonRootQ.DerivePath("m/44'/60'"); err == nil {
		t.Fatal("abs path on non-root quant wallet must fail")
	}
	if _, err := nonRootQ.DerivePath("83696968'/128169'/32'/0'"); err != nil {
		t.Fatalf("relative bip85 path on non-root quant wallet: %v", err)
	}

	// FilePreviousHashStore branches: corrupt JSON, SetItem, SetItemIfMatch, RemoveItem, persist error rollback
	tmpDir := t.TempDir()
	corruptPath := filepath.Join(tmpDir, "corrupt.json")
	_ = os.WriteFile(corruptPath, []byte("{bad"), 0o600)
	if _, err := account.NewFilePreviousHashStore(corruptPath); err == nil {
		t.Fatal("corrupt store file must fail")
	}
	goodPath := filepath.Join(tmpDir, "sub", "store.json")
	fs, err := account.NewFilePreviousHashStore(goodPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := fs.GetItem(a.Address()); err != nil || ok {
		t.Fatal("expected empty store")
	}
	if ok, err := fs.SetItemIfMatch(a.Address(), nil, h1Hex); err != nil || !ok {
		t.Fatalf("CAS nil->h1 failed: ok=%v err=%v", ok, err)
	}
	if ok, err := fs.SetItemIfMatch(a.Address(), nil, h1Hex); err != nil || ok {
		t.Fatal("CAS nil->h1 when exists must return false")
	}
	wrongExp := hex.EncodeToString(h2)
	if ok, err := fs.SetItemIfMatch(a.Address(), &wrongExp, hex.EncodeToString(h2)); err != nil || ok {
		t.Fatal("CAS wrong expected must return false")
	}
	if ok, err := fs.SetItemIfMatch(a.Address(), &h1Hex, hex.EncodeToString(h2)); err != nil || !ok {
		t.Fatal("CAS h1->h2 failed")
	}
	if err := fs.SetItem(a.Address(), h1Hex); err != nil {
		t.Fatal(err)
	}
	if err := fs.RemoveItem(a.Address()); err != nil {
		t.Fatal(err)
	}
	// Reload empty persisted store
	fs2, err := account.NewFilePreviousHashStore(goodPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := fs2.GetItem(a.Address()); ok {
		t.Fatal("expected removed item to stay removed")
	}
	// MemoryPreviousHashStore CAS mismatch branches
	ms := account.NewMemoryPreviousHashStore()
	_ = ms.SetItem(a.Address(), h1Hex)
	if ok, _ := ms.SetItemIfMatch(a.Address(), nil, h1Hex); ok {
		t.Fatal("memory CAS nil when exists must fail")
	}
	if ok, _ := ms.SetItemIfMatch(a.Address(), &wrongExp, h1Hex); ok {
		t.Fatal("memory CAS wrong expected must fail")
	}
	_ = ms.RemoveItem(a.Address())
}

type stubPrevHashStore struct {
	getVal string
	getOk  bool
	getErr error
	setErr error
	casOk  bool
	casErr error
	remErr error
}

func (s *stubPrevHashStore) GetItem(string) (string, bool, error) { return s.getVal, s.getOk, s.getErr }
func (s *stubPrevHashStore) SetItem(string, string) error         { return s.setErr }
func (s *stubPrevHashStore) SetItemIfMatch(string, *string, string) (bool, error) {
	return s.casOk, s.casErr
}
func (s *stubPrevHashStore) RemoveItem(string) error { return s.remErr }

func base58CheckEncodeTest(payload []byte) string {
	const alpha = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	full := append(append([]byte(nil), payload...), second[:4]...)
	num := new(big.Int).SetBytes(full)
	base := big.NewInt(58)
	mod := new(big.Int)
	var out []byte
	for num.Sign() > 0 {
		num.DivMod(num, base, mod)
		out = append(out, alpha[mod.Int64()])
	}
	for _, b := range full {
		if b != 0 {
			break
		}
		out = append(out, alpha[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func TestAccountStoreErrorsBIP32AndJWTEdgeBranches(t *testing.T) {
	h1 := bytes.Repeat([]byte{0x11}, 32)
	h2 := bytes.Repeat([]byte{0x22}, 32)
	boom := errors.New("store failure")

	// Account & QuantAccount option/store error branches
	if _, err := account.AccountFromPrivateKeyHex("zzzz"); err == nil {
		t.Fatal("invalid hex must fail")
	}
	if _, err := account.RandomAccount(account.WithPreviousHashHex("zzzz")); err == nil {
		t.Fatal("invalid WithPreviousHashHex must fail")
	}

	type prevHashAccount interface {
		account.Account
		LoadPreviousHash([]byte) error
		RollbackPreviousHash([]byte, []byte) error
	}
	// Test Secp256k1Account and QuantAccount with stub store errors, CAS conflicts, and LoadPreviousHash
	for _, isQuant := range []bool{false, true} {
		store := &stubPrevHashStore{}
		var acct prevHashAccount
		var err error
		if isQuant {
			acct, err = account.RandomQuantAccount(account.WithPreviousHashStore(store))
		} else {
			acct, err = account.RandomAccount(account.WithPreviousHashStore(store))
		}
		if err != nil {
			t.Fatal(err)
		}
		if acct.PreviousHashHex() != nil {
			t.Fatal("genesis PreviousHashHex should be nil")
		}
		store.getErr = boom
		if err := acct.LoadPreviousHash(nil); err == nil {
			t.Fatal("LoadPreviousHash getErr must propagate")
		}
		store.getErr = nil
		store.getOk = true
		store.getVal = "not-a-valid-32-byte-hash"
		if err := acct.LoadPreviousHash(nil); err == nil {
			t.Fatal("LoadPreviousHash invalid stored hash must fail")
		}

		// Sign CAS error & conflict
		store.casErr = boom
		if _, err := acct.Sign(h1); !errors.Is(err, boom) {
			t.Fatalf("expected store error, got %v", err)
		}
		store.casErr = nil
		store.casOk = false
		if _, err := acct.Sign(h1); !errors.Is(err, account.ErrPreviousHashConflict) {
			t.Fatalf("expected ErrPreviousHashConflict, got %v", err)
		}
		// Sign success then rollback store error on RemoveItem and SetItemIfMatch
		store.casOk = true
		if _, err := acct.Sign(h1); err != nil {
			t.Fatal(err)
		}
		store.remErr = boom
		if err := acct.RollbackPreviousHash(h1, nil); !errors.Is(err, boom) {
			t.Fatalf("expected RemoveItem error, got %v", err)
		}
		store.remErr = nil
		store.casErr = boom
		if err := acct.RollbackPreviousHash(h1, h2); !errors.Is(err, boom) {
			t.Fatalf("expected SetItemIfMatch rollback error, got %v", err)
		}

		// LoadPreviousHash explicit with nil store
		var noStore prevHashAccount
		if isQuant {
			noStore, _ = account.RandomQuantAccount()
		} else {
			noStore, _ = account.RandomAccount()
		}
		if err := noStore.LoadPreviousHash(h1); err != nil {
			t.Fatalf("LoadPreviousHash explicit without store failed: %v", err)
		}
	}

	// BIP-32 ParseExtendedKey edge cases & nil receiver guards
	var nilExt *account.ExtendedKey
	if _, err := nilExt.DeriveChild(0); err == nil {
		t.Fatal("nil DeriveChild must fail")
	}
	if _, err := nilExt.DerivePath("m/0"); err == nil {
		t.Fatal("nil DerivePath must fail")
	}
	// Short valid base58check payload (<78 bytes)
	if _, err := account.ParseExtendedKey(base58CheckEncodeTest([]byte{0x00, 0x01, 0x02})); err == nil {
		t.Fatal("short payload xprv must fail")
	}
	// Valid 78-byte buffer with bad key prefix (raw[45] != 0x00)
	buf := make([]byte, 78)
	binary.BigEndian.PutUint32(buf[0:4], 0x0488ADE4)
	buf[45] = 0x01
	buf[77] = 0x01
	if _, err := account.ParseExtendedKey(base58CheckEncodeTest(buf)); err == nil {
		t.Fatal("non-zero key prefix must fail")
	}
	// Depth 0 with non-zero childNum
	buf[45] = 0x00
	binary.BigEndian.PutUint32(buf[9:13], 1)
	if _, err := account.ParseExtendedKey(base58CheckEncodeTest(buf)); err == nil {
		t.Fatal("depth 0 with non-zero childNum must fail")
	}
	// Depth 0 with zero private scalar
	binary.BigEndian.PutUint32(buf[9:13], 0)
	buf[77] = 0x00
	if _, err := account.ParseExtendedKey(base58CheckEncodeTest(buf)); err == nil {
		t.Fatal("zero private scalar must fail")
	}
	// Bad checksum
	validXprv := func() string {
		mk, _ := account.NewMasterKey(bytes.Repeat([]byte{0x42}, 32))
		return mk.Serialize()
	}()
	badCksum := validXprv[:len(validXprv)-1]
	if validXprv[len(validXprv)-1] == '1' {
		badCksum += "2"
	} else {
		badCksum += "1"
	}
	if _, err := account.ParseExtendedKey(badCksum); err == nil {
		t.Fatal("bad base58check checksum must fail")
	}
	// Valid xprv -> WalletFromExtendedKeyString & QuantWalletFromExtendedKeyString
	if w, err := account.WalletFromExtendedKeyString(validXprv); err != nil || w.Path() != "m" {
		t.Fatalf("WalletFromExtendedKeyString: %v", err)
	}
	if qw, err := account.QuantWalletFromExtendedKeyString(validXprv); err != nil || qw.Path() != "m" {
		t.Fatalf("QuantWalletFromExtendedKeyString: %v", err)
	}
	// Invalid parent key scalar on DeriveChild & bad path on DerivePath / Bip85DeriveEntropy
	badParent := &account.ExtendedKey{Key: make([]byte, 32), ChainCode: make([]byte, 32)}
	if _, err := badParent.DeriveChild(0); err == nil {
		t.Fatal("invalid parent scalar must fail")
	}
	mk, _ := account.NewMasterKey(bytes.Repeat([]byte{0x42}, 32))
	if _, err := mk.DerivePath("m/bad"); err == nil {
		t.Fatal("bad DerivePath must fail")
	}
	if _, err := account.Bip85DeriveEntropy(mk, "m/bad", 32); err == nil {
		t.Fatal("bad path Bip85DeriveEntropy must fail")
	}
	// Wallet & QuantWallet path/seed edge cases
	mn, _ := account.GenerateMnemonic(128)
	if w, err := account.WalletFromMnemonicWithPassphrase(mn, "pw", ""); err != nil || w.Path() != account.DefaultDerivationPath {
		t.Fatalf("WalletFromMnemonicWithPassphrase empty path: %v", err)
	}
	if _, err := account.WalletFromMnemonicWithPassphrase(mn, "", "M/44'/60'"); err != nil {
		t.Fatalf("WalletFromMnemonicWithPassphrase M/: %v", err)
	}
	if _, err := account.WalletFromMnemonicWithPassphrase(mn, "", "44'/60'"); err != nil {
		t.Fatalf("WalletFromMnemonicWithPassphrase relative: %v", err)
	}
	if _, err := account.WalletFromMnemonicWithPassphrase(mn, "", "m/bad"); err == nil {
		t.Fatal("bad wallet path must fail")
	}
	if _, err := account.WalletFromSeed([]byte{1, 2}); err == nil {
		t.Fatal("short wallet seed must fail")
	}
	wRoot, _ := account.WalletFromSeed(bytes.Repeat([]byte{0x42}, 32))
	if _, err := wRoot.DerivePath("m/bad"); err == nil {
		t.Fatal("wRoot.DerivePath bad path must fail")
	}
	if qw, err := account.QuantWalletFromMnemonicWithPassphrase(mn, "pw", ""); err != nil || qw.Path() != account.Bip85DefaultQuantPath {
		t.Fatalf("QuantWalletFromMnemonicWithPassphrase empty path: %v", err)
	}
	if _, err := account.QuantWalletFromMnemonicWithPassphrase(mn, "", "m/bad"); err == nil {
		t.Fatal("bad quant wallet path must fail")
	}
	if _, err := account.QuantWalletFromSeed([]byte{1, 2}); err == nil {
		t.Fatal("short quant seed must fail")
	}
	qwRoot, _ := account.QuantWalletFromSeed(bytes.Repeat([]byte{0x42}, 32))
	if _, err := qwRoot.DerivePath("m/bad"); err == nil {
		t.Fatal("qwRoot bad abs path must fail")
	}
	if _, err := qwRoot.DerivePath("bad"); err == nil {
		t.Fatal("qwRoot bad rel path must fail")
	}
	if _, err := qwRoot.DerivePath("m/83696968'/bad"); err == nil {
		t.Fatal("qwRoot bad bip85 abs path must fail")
	}
	if _, err := qwRoot.DerivePath("83696968'/bad"); err == nil {
		t.Fatal("qwRoot bad bip85 rel path must fail")
	}

	// VerifySignature / VerifySignatureHex error branches
	if account.VerifySignature("not-an-address", h1, make([]byte, 64)) {
		t.Fatal("invalid address VerifySignature must be false")
	}
	secpAcct, _ := account.RandomAccount()
	if account.VerifySignature(secpAcct.Address(), h1, make([]byte, 10)) {
		t.Fatal("wrong secp sig len must be false")
	}
	quantAcct, _ := account.RandomQuantAccount()
	if account.VerifySignature(quantAcct.Address(), h1, make([]byte, 10)) {
		t.Fatal("wrong quant sig len must be false")
	}
	if account.VerifySignatureHex(secpAcct.Address(), hex.EncodeToString(h1), "zzzz") {
		t.Fatal("bad sig hex must be false")
	}

	// JWT error branches: Base64URLEncodeJSON unmarshalable, CreateJWT unmarshalable claim, VerifyJWT decode error & invalid iss
	if _, err := account.Base64URLEncodeJSON(func() {}); err == nil {
		t.Fatal("unmarshalable JSON must fail")
	}
	if _, err := account.CreateJWT(secpAcct, account.SignJWTOptions{
		Audience: "https://example.com",
		Claims:   map[string]any{"bad": func() {}},
	}); err == nil {
		t.Fatal("unmarshalable claim must fail CreateJWT")
	}
	if _, err := account.VerifyJWT("not-a-jwt", account.VerifyJWTOptions{}); err == nil {
		t.Fatal("malformed JWT must return error")
	}
	// Valid kid, invalid iss -> hits issErr branch
	hdrB64, _ := account.Base64URLEncodeJSON(map[string]any{
		"alg": account.JWTAlgES256K,
		"typ": account.JWTTyp,
		"kid": secpAcct.Address(),
		"pub": hex.EncodeToString(secpAcct.PublicKeyUncompressed()),
	})
	payB64, _ := account.Base64URLEncodeJSON(map[string]any{
		"schema": account.JWTSchemaSignin,
		"iss":    "bad-iss",
		"aud":    "https://example.com",
		"iat":    int64(100),
		"exp":    int64(9999999999),
	})
	badIssTok := hdrB64 + "." + payB64 + "." + account.Base64URLEncode(make([]byte, 64))
	if res, err := account.VerifyJWT(badIssTok, account.VerifyJWTOptions{}); err != nil || res.OK {
		t.Fatalf("expected invalid iss result, got %+v err=%v", res, err)
	}

	// FilePreviousHashStore: unreadable path (directory) & persist error rollback
	dirAsFile := t.TempDir()
	if _, err := account.NewFilePreviousHashStore(dirAsFile); err == nil {
		t.Fatal("directory path as store file must fail")
	}
	// Trigger persist error by placing a file where parent dir needs to be created
	blocker := filepath.Join(t.TempDir(), "blocker")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	badStore, err := account.NewFilePreviousHashStore(filepath.Join(blocker, "child.json"))
	if err == nil {
		if err := badStore.SetItem("addr", "val"); err == nil {
			t.Fatal("SetItem with unwritable parent must fail")
		}
		if _, err := badStore.SetItemIfMatch("addr", nil, "val"); err == nil {
			t.Fatal("SetItemIfMatch with unwritable parent must fail")
		}
	}
}
