package anviltest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/signer"
)

// Default Anvil pre-funded accounts (10,000 ETH each on chainId 31337).
const (
	ChainID uint64 = 31337

	// Account 0: Default Isolated Signer under firewall protection
	SignerPrivKey = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
	SignerAddr    = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"

	// Account 1: Whitelisted safe recipient
	Recipient1Addr    = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
	Recipient1PrivKey = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"

	// Account 2: Secondary whitelisted recipient / relayer
	Recipient2Addr    = "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
	Recipient2PrivKey = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"

	// Account 3: Collector address used by EvilRouter
	CollectorAddr = "0x90f79bf6eb2c4f870365e785982e1f101e93b906"

	// Account 5: Blacklisted known attacker / sweeper
	BlacklistedAddr = "0x9965507d1a55bcc2695c58ba16fb37d819b0a4dc"

	// Account 6: Contract deployer (separate from SignerAddr so signer nonce starts cleanly at 0)
	DeployerPrivKey = "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba"
	DeployerAddr    = "0x976ea74026e726554db657fa54763abd0c3a0aa9"
)

var (
	buildOnce sync.Once
	buildErr  error
)

// Env holds a live running `anvil --hardfork prague` instance and RPC helper.
type Env struct {
	T       testing.TB
	Port    int
	RPCURL  string
	RPC     *eth.RPCClient
	Cmd     *exec.Cmd
	RepoDir string
}

// RepoRoot resolves the absolute root directory of `agent-sign-firewall`.
func RepoRoot(t testing.TB) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
}

// FreePort asks the OS kernel for an available localhost TCP port.
func FreePort(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("allocate free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// StartAnvil launches a real `anvil --hardfork prague` EVM node on a dedicated port and cleans it up on test exit.
func StartAnvil(t testing.TB) *Env {
	t.Helper()
	repo := RepoRoot(t)
	port := FreePort(t)
	host := fmt.Sprintf("localhost:%d", port)
	u := url.URL{Scheme: "http", Host: host}
	rpcURL := u.String()

	cmd := exec.Command("anvil",
		"--hardfork", "prague",
		"--port", fmt.Sprintf("%d", port),
		"--chain-id", "31337",
		"--silent",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start anvil --hardfork prague: %v", err)
	}

	rpcClient := eth.NewRPCClient(rpcURL, 8*time.Second)
	env := &Env{
		T:       t,
		Port:    port,
		RPCURL:  rpcURL,
		RPC:     rpcClient,
		Cmd:     cmd,
		RepoDir: repo,
	}

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})

	// Wait until Anvil JSON-RPC responds to eth_chainId
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		cid, err := rpcClient.ChainID(ctx)
		cancel()
		if err == nil && cid == ChainID {
			return env
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatalf("anvil on %s did not become ready within 10s", rpcURL)
	return nil
}

// EnsureContractsBuilt runs `forge build` once across the test binary if out/ artifacts are missing.
func EnsureContractsBuilt(t testing.TB, repoDir string) {
	t.Helper()
	contractsDir := filepath.Join(repoDir, "examples", "contracts")
	buildOnce.Do(func() {
		usdcArtifact := filepath.Join(contractsDir, "out", "TestUSDC.sol", "TestUSDC.json")
		routerArtifact := filepath.Join(contractsDir, "out", "EvilRouter.sol", "EvilRouter.json")
		if _, err1 := os.Stat(usdcArtifact); err1 == nil {
			if _, err2 := os.Stat(routerArtifact); err2 == nil {
				return
			}
		}
		cmd := exec.Command("forge", "build", "--root", contractsDir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			buildErr = fmt.Errorf("forge build failed: %w\n%s", err, string(out))
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
}

type foundryArtifact struct {
	Bytecode struct {
		Object string `json:"object"`
	} `json:"bytecode"`
}

func loadArtifactBytecode(t testing.TB, repoDir, solFile, contractName string) []byte {
	t.Helper()
	EnsureContractsBuilt(t, repoDir)
	p := filepath.Join(repoDir, "examples", "contracts", "out", solFile, contractName+".json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read foundry artifact %s: %v", p, err)
	}
	var art foundryArtifact
	if err := json.Unmarshal(raw, &art); err != nil {
		t.Fatalf("parse foundry artifact %s: %v", p, err)
	}
	code, err := eth.ParseHexBytes(art.Bytecode.Object)
	if err != nil || len(code) == 0 {
		t.Fatalf("invalid bytecode in %s: %v", p, err)
	}
	return code
}

// DeployFixtures deploys real TestUSDC, DelegateImpl, and EvilRouter contracts onto the live Anvil chain
// using DeployerPrivKey (Account 6), minting `initialSignerUSDC` (6 decimals) to SignerAddr.
type DeployedFixtures struct {
	USDCAddr         string
	DelegateImplAddr string
	EvilRouterAddr   string
}

func (e *Env) DeployFixtures(initialSignerUSDC *big.Int) DeployedFixtures {
	e.T.Helper()
	depSigner, err := signer.NewSignerFromHex(DeployerPrivKey)
	if err != nil {
		e.T.Fatalf("init deployer signer: %v", err)
	}

	// 1. Deploy TestUSDC(address initialHolder, uint256 initialSupply)
	usdcCode := loadArtifactBytecode(e.T, e.RepoDir, "TestUSDC.sol", "TestUSDC")
	usdcCtor := append(encodeABIAddr(e.T, SignerAddr), encodeABIUint256(initialSignerUSDC)...)
	usdcAddr := e.deployRawContract(depSigner, append(usdcCode, usdcCtor...))

	// 2. Deploy DelegateImpl()
	delCode := loadArtifactBytecode(e.T, e.RepoDir, "EvilRouter.sol", "DelegateImpl")
	delAddr := e.deployRawContract(depSigner, delCode)

	// 3. Deploy EvilRouter(address _token, address _collector, address _delegateTarget)
	rtrCode := loadArtifactBytecode(e.T, e.RepoDir, "EvilRouter.sol", "EvilRouter")
	var rtrCtor []byte
	rtrCtor = append(rtrCtor, encodeABIAddr(e.T, usdcAddr)...)
	rtrCtor = append(rtrCtor, encodeABIAddr(e.T, CollectorAddr)...)
	rtrCtor = append(rtrCtor, encodeABIAddr(e.T, delAddr)...)
	rtrAddr := e.deployRawContract(depSigner, append(rtrCode, rtrCtor...))

	return DeployedFixtures{
		USDCAddr:         strings.ToLower(usdcAddr),
		DelegateImplAddr: strings.ToLower(delAddr),
		EvilRouterAddr:   strings.ToLower(rtrAddr),
	}
}

func (e *Env) deployRawContract(depSigner *signer.IsolatedSigner, initCode []byte) string {
	e.T.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	nonce, err := depSigner.AcquireNonce(ctx, ChainID, e.RPC)
	if err != nil {
		e.T.Fatalf("acquire deployer nonce: %v", err)
	}
	tx := &eth.DynamicFeeTx{
		ChainID:              ChainID,
		Nonce:                nonce,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(10_000_000_000),
		GasLimit:             3_500_000,
		To:                   "",
		Value:                big.NewInt(0),
		Data:                 initCode,
	}
	rawSigned, _, err := depSigner.SignDynamicFeeTx(tx)
	if err != nil {
		e.T.Fatalf("sign deploy tx: %v", err)
	}
	txHash, err := e.RPC.SendRawTransaction(ctx, rawSigned)
	if err != nil {
		e.T.Fatalf("broadcast deploy tx: %v", err)
	}
	rcpt := e.WaitReceipt(txHash)
	if rcpt.Status != "0x1" || rcpt.ContractAddress == "" {
		e.T.Fatalf("contract deploy failed: status=%s addr=%s", rcpt.Status, rcpt.ContractAddress)
	}
	return strings.ToLower(rcpt.ContractAddress)
}

// WaitReceipt polls eth_getTransactionReceipt on the live Anvil node until mined.
func (e *Env) WaitReceipt(txHash string) *eth.TxReceipt {
	e.T.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		rcpt, err := e.RPC.GetTransactionReceipt(ctx, txHash)
		cancel()
		if err == nil && rcpt != nil && rcpt.BlockNumber != "" {
			return rcpt
		}
		time.Sleep(40 * time.Millisecond)
	}
	e.T.Fatalf("timed out waiting for receipt %s", txHash)
	return nil
}

// ERC20BalanceOf queries real on-chain TestUSDC.balanceOf(account) via eth_call.
func (e *Env) ERC20BalanceOf(tokenAddr, account string) *big.Int {
	e.T.Helper()
	// balanceOf(address) = 0x70a08231
	sel, _ := hex.DecodeString("70a08231")
	data := append(sel, encodeABIAddr(e.T, account)...)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := e.RPC.EthCall(ctx, eth.CallMsg{
		To:   tokenAddr,
		Data: "0x" + hex.EncodeToString(data),
	}, "latest")
	if err != nil {
		e.T.Fatalf("ERC20BalanceOf(%s, %s) failed: %v", tokenAddr, account, err)
	}
	return new(big.Int).SetBytes(out)
}

// DirectApproveFromSigner broadcasts a direct pre-test approval (e.g. legacy allowance before firewall was installed).
func (e *Env) DirectApproveFromSigner(tokenAddr, spender string, amount *big.Int) {
	e.T.Helper()
	sgn, err := signer.NewSignerFromHex(SignerPrivKey)
	if err != nil {
		e.T.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	nonce, err := e.RPC.GetTransactionCount(ctx, sgn.Address(), "pending")
	if err != nil {
		e.T.Fatal(err)
	}
	sel, _ := hex.DecodeString("095ea7b3")
	var data []byte
	data = append(data, sel...)
	data = append(data, encodeABIAddr(e.T, spender)...)
	data = append(data, encodeABIUint256(amount)...)

	tx := &eth.DynamicFeeTx{
		ChainID:              ChainID,
		Nonce:                nonce,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(10_000_000_000),
		GasLimit:             120_000,
		To:                   tokenAddr,
		Value:                big.NewInt(0),
		Data:                 data,
	}
	raw, _, err := sgn.SignDynamicFeeTx(tx)
	if err != nil {
		e.T.Fatal(err)
	}
	txHash, err := e.RPC.SendRawTransaction(ctx, raw)
	if err != nil {
		e.T.Fatal(err)
	}
	rcpt := e.WaitReceipt(txHash)
	if rcpt.Status != "0x1" {
		e.T.Fatalf("direct approve failed: %+v", rcpt)
	}
}

// SetEIP7702Delegation sets exact 23-byte `0xef0100 || delegate20B` code on targetAddr via Anvil RPC.
func (e *Env) SetEIP7702Delegation(targetAddr, delegateAddr string) {
	e.T.Helper()
	d20, err := eth.ParseExactAddress20(delegateAddr)
	if err != nil {
		e.T.Fatal(err)
	}
	codeHex := "0xef0100" + hex.EncodeToString(d20[:])
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err := e.RPC.Call(ctx, "anvil_setCode", []any{targetAddr, codeHex}, nil); err != nil {
		e.T.Fatalf("anvil_setCode 7702 failed: %v", err)
	}
}

// ClearCode resets runtime bytecode on targetAddr to empty `0x`.
func (e *Env) ClearCode(targetAddr string) {
	e.T.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err := e.RPC.Call(ctx, "anvil_setCode", []any{targetAddr, "0x"}, nil); err != nil {
		e.T.Fatalf("anvil_setCode clear failed: %v", err)
	}
}

// SubmitEIP3009OnChain uses Recipient2PrivKey as a relayer to execute TestUSDC.transferWithAuthorization on-chain.
func (e *Env) SubmitEIP3009OnChain(
	usdcAddr, from, to string,
	value *big.Int,
	validAfter, validBefore uint64,
	nonceHex string,
	sig65Hex string,
) *eth.TxReceipt {
	e.T.Helper()
	sigBytes, err := eth.ParseHexBytes(sig65Hex)
	if err != nil || len(sigBytes) != 65 {
		e.T.Fatalf("expected 65-byte EIP-3009 signature, got len=%d err=%v", len(sigBytes), err)
	}
	rBytes := sigBytes[0:32]
	sBytes := sigBytes[32:64]
	vByte := sigBytes[64]

	nonceBytes, err := eth.ParseHexBytes(nonceHex)
	if err != nil || len(nonceBytes) != 32 {
		e.T.Fatalf("invalid 32-byte nonce %s", nonceHex)
	}

	// transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)
	fnHash := eth.Keccak256([]byte("transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)"))
	var calldata []byte
	calldata = append(calldata, fnHash[:4]...)
	calldata = append(calldata, encodeABIAddr(e.T, from)...)
	calldata = append(calldata, encodeABIAddr(e.T, to)...)
	calldata = append(calldata, encodeABIUint256(value)...)
	calldata = append(calldata, encodeABIUint256(new(big.Int).SetUint64(validAfter))...)
	calldata = append(calldata, encodeABIUint256(new(big.Int).SetUint64(validBefore))...)
	calldata = append(calldata, nonceBytes...)
	calldata = append(calldata, encodeABIUint256(new(big.Int).SetUint64(uint64(vByte)))...)
	calldata = append(calldata, rBytes...)
	calldata = append(calldata, sBytes...)

	relayer, err := signer.NewSignerFromHex(Recipient2PrivKey)
	if err != nil {
		e.T.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	relNonce, err := e.RPC.GetTransactionCount(ctx, relayer.Address(), "pending")
	if err != nil {
		e.T.Fatal(err)
	}
	tx := &eth.DynamicFeeTx{
		ChainID:              ChainID,
		Nonce:                relNonce,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(10_000_000_000),
		GasLimit:             250_000,
		To:                   usdcAddr,
		Value:                big.NewInt(0),
		Data:                 calldata,
	}
	raw, _, err := relayer.SignDynamicFeeTx(tx)
	if err != nil {
		e.T.Fatal(err)
	}
	txHash, err := e.RPC.SendRawTransaction(ctx, raw)
	if err != nil {
		e.T.Fatalf("on-chain transferWithAuthorization reverted: %v", err)
	}
	return e.WaitReceipt(txHash)
}

func EncodeSelectorCall(t testing.TB, sig string, words ...[]byte) string {
	t.Helper()
	h := eth.Keccak256([]byte(sig))
	out := append([]byte{}, h[:4]...)
	for _, w := range words {
		out = append(out, w...)
	}
	return "0x" + hex.EncodeToString(out)
}

func ABIWordAddr(t testing.TB, addr string) []byte { return encodeABIAddr(t, addr) }
func ABIWordUint(v *big.Int) []byte                { return encodeABIUint256(v) }

func encodeABIAddr(t testing.TB, addr string) []byte {
	t.Helper()
	a20, err := eth.ParseExactAddress20(addr)
	if err != nil {
		t.Fatal(err)
	}
	var w [32]byte
	copy(w[12:], a20[:])
	return w[:]
}

func encodeABIUint256(v *big.Int) []byte {
	var w [32]byte
	if v != nil && v.Sign() > 0 {
		b := v.Bytes()
		copy(w[32-len(b):], b)
	}
	return w[:]
}
