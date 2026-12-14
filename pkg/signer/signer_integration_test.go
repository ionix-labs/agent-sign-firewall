package signer_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ionix-labs/agent-sign-firewall/internal/anviltest"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/signer"
)

func TestSuiteA_CryptoKeystoreAndLiveEIP3009(t *testing.T) {
	env := anviltest.StartAnvil(t)
	fixtures := env.DeployFixtures(big.NewInt(10_000_000_000)) // 10,000 USDC

	// 1. Encrypted Keystore (scrypt + AES-256-GCM) import, decrypt, and wrong-password rejection
	ksPath := filepath.Join(t.TempDir(), "signer.keystore.json")
	pw := []byte("CorrectHorseBatteryStaple!2026")

	addr, err := signer.ImportPrivateKeyToKeystore(ksPath, anviltest.SignerPrivKey, pw)
	if err != nil {
		t.Fatalf("ImportPrivateKeyToKeystore failed: %v", err)
	}
	if !strings.EqualFold(addr, anviltest.SignerAddr) {
		t.Fatalf("keystore address = %s, want %s", addr, anviltest.SignerAddr)
	}

	if _, err := signer.LoadKeystore(ksPath, []byte("WrongPassword123!")); err == nil {
		t.Fatal("expected LoadKeystore with wrong password to fail")
	}

	sgn, err := signer.LoadKeystore(ksPath, pw)
	if err != nil {
		t.Fatalf("LoadKeystore failed: %v", err)
	}
	// Verify String() redaction never leaks private key hex
	if strings.Contains(strings.ToLower(sgn.String()), "ac0974bec39a") {
		t.Fatal("IsolatedSigner.String() leaked private key bytes!")
	}

	// 2. Pure-Go EIP-1559 signing, live broadcast to Anvil Prague, and balance verification + raw tx roundtrip
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	balBefore, err := env.RPC.GetBalance(ctx, anviltest.Recipient1Addr, "latest")
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := sgn.AcquireNonce(ctx, anviltest.ChainID, env.RPC)
	if err != nil {
		t.Fatal(err)
	}
	sendWei := big.NewInt(123_456_000_000_000_000) // 0.123456 ETH
	dynTx := &eth.DynamicFeeTx{
		ChainID:              anviltest.ChainID,
		Nonce:                nonce,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(10_000_000_000),
		GasLimit:             21_000,
		To:                   anviltest.Recipient1Addr,
		Value:                sendWei,
	}
	rawSigned, _, err := sgn.SignDynamicFeeTx(dynTx)
	if err != nil {
		t.Fatalf("SignDynamicFeeTx failed: %v", err)
	}

	// Verify ParseSignedRawTx + ecrecover matches signer
	parsed, err := eth.ParseSignedRawTx(rawSigned)
	if err != nil {
		t.Fatalf("ParseSignedRawTx(0x02) failed: %v", err)
	}
	if !strings.EqualFold(parsed.From, anviltest.SignerAddr) {
		t.Fatalf("ecrecover from = %s, want %s", parsed.From, anviltest.SignerAddr)
	}

	txHash, err := env.RPC.SendRawTransaction(ctx, rawSigned)
	if err != nil {
		t.Fatalf("SendRawTransaction failed: %v", err)
	}
	rcpt := env.WaitReceipt(txHash)
	if rcpt.Status != "0x1" {
		t.Fatalf("on-chain receipt status = %s", rcpt.Status)
	}
	balAfter, err := env.RPC.GetBalance(ctx, anviltest.Recipient1Addr, "latest")
	if err != nil {
		t.Fatal(err)
	}
	if diff := new(big.Int).Sub(balAfter, balBefore); diff.Cmp(sendWei) != 0 {
		t.Fatalf("recipient balance delta = %s, want %s", diff, sendWei)
	}

	// 3. Pure-Go EIP-712 / EIP-3009 SignTypedData verified on-chain by Solidity TestUSDC.transferWithAuthorization (ecrecover)
	now := uint64(time.Now().Unix())
	validBefore := now + 1800
	nonce32 := "0x" + strings.Repeat("ab", 32)
	usdcTransferAmt := big.NewInt(250_000_000) // 250 USDC

	tdObj := map[string]any{
		"types": map[string]any{
			"EIP712Domain": []map[string]string{
				{"name": "name", "type": "string"},
				{"name": "version", "type": "string"},
				{"name": "chainId", "type": "uint256"},
				{"name": "verifyingContract", "type": "address"},
			},
			"TransferWithAuthorization": []map[string]string{
				{"name": "from", "type": "address"},
				{"name": "to", "type": "address"},
				{"name": "value", "type": "uint256"},
				{"name": "validAfter", "type": "uint256"},
				{"name": "validBefore", "type": "uint256"},
				{"name": "nonce", "type": "bytes32"},
			},
		},
		"primaryType": "TransferWithAuthorization",
		"domain": map[string]any{
			"name":              "Test USD Coin",
			"version":           "2",
			"chainId":           anviltest.ChainID,
			"verifyingContract": fixtures.USDCAddr,
		},
		"message": map[string]any{
			"from":        anviltest.SignerAddr,
			"to":          anviltest.Recipient1Addr,
			"value":       usdcTransferAmt.String(),
			"validAfter":  0,
			"validBefore": validBefore,
			"nonce":       nonce32,
		},
	}
	rawTD, _ := json.Marshal(tdObj)
	td, err := eth.ParseTypedData(rawTD)
	if err != nil {
		t.Fatalf("ParseTypedData failed: %v", err)
	}
	sigHex, v, _, _, _, err := sgn.SignTypedData(td)
	if err != nil {
		t.Fatalf("SignTypedData failed: %v", err)
	}
	if v != 27 && v != 28 {
		t.Fatalf("expected Solidity normalized v in {27,28}, got %d", v)
	}

	usdcBefore := env.ERC20BalanceOf(fixtures.USDCAddr, anviltest.Recipient1Addr)
	rcpt3009 := env.SubmitEIP3009OnChain(
		fixtures.USDCAddr,
		anviltest.SignerAddr,
		anviltest.Recipient1Addr,
		usdcTransferAmt,
		0,
		validBefore,
		nonce32,
		sigHex,
	)
	if rcpt3009.Status != "0x1" {
		t.Fatalf("on-chain EIP-3009 transferWithAuthorization status=%s", rcpt3009.Status)
	}
	usdcAfter := env.ERC20BalanceOf(fixtures.USDCAddr, anviltest.Recipient1Addr)
	if got := new(big.Int).Sub(usdcAfter, usdcBefore); got.Cmp(usdcTransferAmt) != 0 {
		t.Fatalf("on-chain USDC delta = %s, want %s", got, usdcTransferAmt)
	}

	// 4. Duplicate JSON key smuggling & malformed ABI calldata rejection
	smuggledJSON := []byte(`{"types":{"EIP712Domain":[]},"primaryType":"Permit","primaryType":"TransferWithAuthorization","domain":{},"message":{}}`)
	if _, err := eth.ParseTypedData(smuggledJSON); err == nil {
		t.Fatal("expected duplicate JSON key payload to be rejected")
	}
	// Truncated ERC20 transfer calldata (< 68 bytes)
	shortCalldata, _ := hex.DecodeString("a9059cbb00001122")
	if _, err := eth.DecodeCalldata(fixtures.USDCAddr, big.NewInt(0), shortCalldata); err == nil {
		t.Fatal("expected truncated ERC20 calldata to fail closed")
	}
	// Dirty high-bit address word in ERC20 approve
	dirtyApprove, _ := hex.DecodeString("095ea7b3" + "ff" + strings.Repeat("00", 11) + strings.TrimPrefix(anviltest.Recipient1Addr, "0x") + strings.Repeat("00", 31) + "01")
	if _, err := eth.DecodeCalldata(fixtures.USDCAddr, big.NewInt(0), dirtyApprove); err == nil {
		t.Fatal("expected dirty upper-12-byte address padding to fail closed")
	}

	// 5. EIP-7702 Type 0x04 raw transaction parsing + chainId=0 authorization detection
	sweeper20, _ := eth.ParseExactAddress20(anviltest.BlacklistedAddr)
	to20, _ := eth.ParseExactAddress20(anviltest.Recipient1Addr)
	authTuple := eth.RLPEncodeList(
		eth.RLPEncodeUint64(0), // chain_id = 0 cross-chain replay!
		eth.RLPEncodeBytes(sweeper20[:]),
		eth.RLPEncodeUint64(0),
		eth.RLPEncodeUint64(0),
		eth.RLPEncodeBytes([]byte{0x01}),
		eth.RLPEncodeBytes([]byte{0x02}),
	)
	unsigned7702 := [][]byte{
		eth.RLPEncodeUint64(anviltest.ChainID),
		eth.RLPEncodeUint64(5),
		eth.RLPEncodeUint64(1_000_000_000),
		eth.RLPEncodeUint64(5_000_000_000),
		eth.RLPEncodeUint64(50_000),
		eth.RLPEncodeBytes(to20[:]),
		eth.RLPEncodeUint64(0),
		eth.RLPEncodeBytes(nil),
		eth.RLPEncodeList(),
		eth.RLPEncodeList(authTuple),
	}
	hash7702 := eth.Keccak256([]byte{eth.TxTypeSetCode}, eth.RLPEncodeList(unsigned7702...))
	yp7702, r7702, s7702, err := sgn.SignDigest(hash7702)
	if err != nil {
		t.Fatal(err)
	}
	rEnc, _ := eth.RLPEncodeBigInt(r7702)
	sEnc, _ := eth.RLPEncodeBigInt(s7702)
	signed7702List := append(unsigned7702, eth.RLPEncodeUint64(uint64(yp7702)), rEnc, sEnc)
	raw7702 := append([]byte{eth.TxTypeSetCode}, eth.RLPEncodeList(signed7702List...)...)

	p7702, err := eth.ParseSignedRawTx(raw7702)
	if err != nil {
		t.Fatalf("ParseSignedRawTx(0x04) failed: %v", err)
	}
	if p7702.Type != eth.TxTypeSetCode || len(p7702.Authorizations) != 1 || p7702.Authorizations[0].ChainID != 0 {
		t.Fatalf("unexpected parsed EIP-7702 tx: %+v", p7702)
	}
	if !strings.EqualFold(p7702.From, anviltest.SignerAddr) {
		t.Fatalf("recovered 0x04 sender = %s, want %s", p7702.From, anviltest.SignerAddr)
	}
}
