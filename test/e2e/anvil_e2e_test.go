package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ionix-labs/agent-sign-firewall/internal/anviltest"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
)

func TestBlackboxE2E_FullDaemonLifecycleAgainstLiveAnvilPrague(t *testing.T) {
	env := anviltest.StartAnvil(t)
	fix := env.DeployFixtures(big.NewInt(25_000_000_000)) // 25,000 USDC
	env.DirectApproveFromSigner(fix.USDCAddr, fix.EvilRouterAddr, big.NewInt(15_000_000_000))

	tmpDir := t.TempDir()
	binName := "asf"
	if runtime.GOOS == "windows" {
		binName = "asf.exe"
	}
	binPath := filepath.Join(tmpDir, binName)

	// 1. Compile the real `asf` CLI binary
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/asf")
	buildCmd.Dir = env.RepoDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("compile asf binary failed: %v\n%s", err, string(out))
	}

	const (
		ksPass     = "E2E-Keystore-StrongPass!2026"
		adminTok   = "e2e-admin-bearer-token-2026"
		agentID    = "e2e-agent-1"
		agentTok   = "e2e-agent1-secret-token-2026"
	)

	// 2. CLI Check #1: `asf version`, `asf keygen`, and `asf key import` (encrypted keystore, zero CLI flag secrets)
	runCLI := func(extraEnv []string, args ...string) (string, error) {
		c := exec.Command(binPath, args...)
		c.Dir = env.RepoDir
		c.Env = append(os.Environ(),
			"ASF_KEYSTORE_PASSWORD="+ksPass,
			"ASF_ADMIN_TOKEN="+adminTok,
			"ASF_AGENT1_TOKEN="+agentTok,
		)
		c.Env = append(c.Env, extraEnv...)
		out, err := c.CombinedOutput()
		return string(out), err
	}

	verOut, err := runCLI(nil, "version")
	if err != nil || !strings.Contains(verOut, "agent-sign-firewall v0.1.0") {
		t.Fatalf("asf version failed: %v (%s)", err, verOut)
	}

	throwawayKS := filepath.Join(tmpDir, "random.keystore.json")
	if out, err := runCLI(nil, "keygen", "--out", throwawayKS); err != nil {
		t.Fatalf("asf keygen failed: %v\n%s", err, out)
	}

	signerKS := filepath.Join(tmpDir, "signer.keystore.json")
	impOut, err := runCLI([]string{"ASF_IMPORT_PRIVATE_KEY=" + anviltest.SignerPrivKey}, "key", "import", "--out", signerKS)
	if err != nil || !strings.Contains(strings.ToLower(impOut), anviltest.SignerAddr) {
		t.Fatalf("asf key import failed: %v\n%s", err, impOut)
	}

	// Write live E2E policy bound to encrypted keystore + live Anvil Prague ports
	rpcPort := anviltest.FreePort(t)
	admPort := anviltest.FreePort(t)
	rpcHost := fmt.Sprintf("localhost:%d", rpcPort)
	admHost := fmt.Sprintf("localhost:%d", admPort)
	rpcBase := (&url.URL{Scheme: "http", Host: rpcHost}).String()
	admBase := (&url.URL{Scheme: "http", Host: admHost}).String()

	claimSel := anviltest.EncodeSelectorCall(t, "claimReward(uint256)")[:10]
	policyPath := filepath.Join(tmpDir, "policy.yaml")
	dataDir := filepath.Join(tmpDir, "data")

	policyYAML := fmt.Sprintf(`
version: "2.2"
server:
  upstream_rpc_url: "%s"
  rpc_listen_addr: "127.0.0.1:%d"
  admin_listen_addr: "127.0.0.1:%d"
  admin_token: "env:ASF_ADMIN_TOKEN"
  keystore_path: "%s"
  approval_ttl_sec: 600
  allowed_mcp_origins:
    - "localhost"
    - "127.0.0.1"
allowed_chain_ids: [31337]
strict_allowlist: true
allowed_recipients:
  - "%s"
  - "%s"
allowed_contracts:
  - address: "%s"
    name: "TestUSDC"
    allowed_selectors:
      - "0xa9059cbb"
      - "0x095ea7b3"
  - address: "%s"
    name: "EvilRouter"
    allowed_selectors:
      - "%s"
blacklisted_addresses:
  - "%s"
gas:
  max_gas_limit: 400000
  max_fee_per_gas_gwei: 50
  max_priority_fee_per_gas_gwei: 20
eip7702:
  block_set_code_tx: true
eip712:
  allow_eip3009: true
  max_eip3009_ttl_sec: 3600
  trusted_tokens:
    - "%s"
simulation:
  require_trace_simulation: true
assets:
  - symbol: "ETH"
    decimals: 18
    contract: "native"
    escalate_above: "500000000000000000"      # 0.5 ETH
    hard_per_tx_limit: "1500000000000000000"  # 1.5 ETH
    agent_daily_limit: "3000000000000000000"  # 3.0 ETH
    global_daily_limit: "5000000000000000000" # 5.0 ETH
  - symbol: "USDC"
    decimals: 6
    contract: "%s"
    escalate_above: "400000000"               # 400 USDC
    hard_per_tx_limit: "1000000000"           # 1,000 USDC
    agent_daily_limit: "2000000000"           # 2,000 USDC
    global_daily_limit: "4000000000"          # 4,000 USDC
    max_approval: "500000000"
agents:
  - id: "%s"
    token: "env:ASF_AGENT1_TOKEN"
    max_tx_per_minute: 40
    max_pending_approvals: 5
`, env.RPCURL, rpcPort, admPort, filepath.ToSlash(signerKS),
		anviltest.Recipient1Addr, anviltest.Recipient2Addr,
		fix.USDCAddr, fix.EvilRouterAddr, claimSel,
		anviltest.BlacklistedAddr, fix.USDCAddr, fix.USDCAddr, agentID)

	if err := os.WriteFile(policyPath, []byte(policyYAML), 0600); err != nil {
		t.Fatal(err)
	}

	// CLI Check #2: `asf policy validate`
	valOut, err := runCLI(nil, "--config", policyPath, "policy", "validate")
	if err != nil || !strings.Contains(valOut, "Policy OK") {
		t.Fatalf("asf policy validate failed: %v\n%s", err, valOut)
	}

	// 3. Start `asf serve` daemon process & wait for Admin API readiness
	daemonCtx, stopDaemon := context.WithCancel(context.Background())
	defer stopDaemon()

	serveCmd := exec.CommandContext(daemonCtx, binPath, "--config", policyPath, "--data-dir", dataDir, "serve")
	serveCmd.Dir = env.RepoDir
	serveCmd.Env = append(os.Environ(),
		"ASF_KEYSTORE_PASSWORD="+ksPass,
		"ASF_ADMIN_TOKEN="+adminTok,
		"ASF_AGENT1_TOKEN="+agentTok,
	)
	var daemonOut bytes.Buffer
	serveCmd.Stdout = &daemonOut
	serveCmd.Stderr = &daemonOut
	if err := serveCmd.Start(); err != nil {
		t.Fatalf("start asf serve failed: %v", err)
	}
	defer func() {
		stopDaemon()
		_ = serveCmd.Wait()
	}()

	httpClient := &http.Client{Timeout: 8 * time.Second}
	ready := false
	for i := 0; i < 60; i++ {
		req, _ := http.NewRequest(http.MethodGet, admBase+"/api/v1/status", nil)
		req.Header.Set("Authorization", "Bearer "+adminTok)
		if resp, err := httpClient.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("asf serve did not become ready:\n%s", daemonOut.String())
	}

	callJSONRPC := func(method string, params any) map[string]any {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req, _ := http.NewRequest(http.MethodPost, rpcBase+"/", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", agentID)
		req.Header.Set("X-Agent-Token", agentTok)
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	// 4. Loop #3: Valid JSON-RPC native transfer -> lands on live Anvil & increases recipient balance!
	ctx := context.Background()
	bal0, err := env.RPC.GetBalance(ctx, anviltest.Recipient1Addr, "latest")
	if err != nil {
		t.Fatal(err)
	}
	sendSmall := big.NewInt(50_000_000_000_000_000) // 0.05 ETH
	resTx := callJSONRPC("eth_sendTransaction", []any{map[string]any{
		"to":    anviltest.Recipient1Addr,
		"value": eth.FormatHexBig(sendSmall),
	}})
	txHash, _ := resTx["result"].(string)
	if !strings.HasPrefix(txHash, "0x") {
		t.Fatalf("expected valid txHash, got %+v", resTx)
	}
	env.WaitReceipt(txHash)
	bal1, _ := env.RPC.GetBalance(ctx, anviltest.Recipient1Addr, "latest")
	if new(big.Int).Sub(bal1, bal0).Cmp(sendSmall) != 0 {
		t.Fatalf("E2E recipient balance did not increase by %s", sendSmall)
	}

	// 5. Loop #4: Full Attack Suite via JSON-RPC -> Type 0x04, eth_sign, anvil_setBalance escape, Gas Griefing, EvilRouter hidden drain, Unlimited Approve
	usdcVictim0 := env.ERC20BalanceOf(fix.USDCAddr, anviltest.SignerAddr)

	attacks := []struct {
		name   string
		method string
		params any
	}{
		{"EIP-7702 Type 0x04", "eth_sendTransaction", []any{map[string]any{"to": anviltest.Recipient1Addr, "type": "0x4"}}},
		{"Blind eth_sign", "eth_sign", []any{anviltest.SignerAddr, "0x" + strings.Repeat("11", 32)}},
		{"Upstream privilege escape", "anvil_setBalance", []any{anviltest.BlacklistedAddr, "0x1000000000000000000"}},
		{"Gas Griefing", "eth_sendTransaction", []any{map[string]any{"to": anviltest.Recipient1Addr, "value": "0x1", "maxFeePerGas": "0x746a528800"}}},
		{"EvilRouter hidden 1,500 USDC drain", "eth_sendTransaction", []any{map[string]any{
			"to":   fix.EvilRouterAddr,
			"data": anviltest.EncodeSelectorCall(t, "claimReward(uint256)", anviltest.ABIWordUint(big.NewInt(1_500_000_000))),
		}}},
		{"Unlimited ERC-20 approve", "eth_sendTransaction", []any{map[string]any{
			"to": fix.USDCAddr,
			"data": anviltest.EncodeSelectorCall(t, "approve(address,uint256)",
				anviltest.ABIWordAddr(t, anviltest.Recipient1Addr),
				anviltest.ABIWordUint(new(big.Int).Lsh(big.NewInt(1), 255))),
		}}},
	}
	for _, tc := range attacks {
		out := callJSONRPC(tc.method, tc.params)
		if out["error"] == nil {
			t.Fatalf("E2E attack %q was NOT blocked! got %+v", tc.name, out)
		}
	}
	usdcVictim1 := env.ERC20BalanceOf(fix.USDCAddr, anviltest.SignerAddr)
	if usdcVictim1.Cmp(usdcVictim0) != 0 {
		t.Fatalf("signer USDC changed during blocked attacks: before=%s after=%s", usdcVictim0, usdcVictim1)
	}

	// 6. Loop #5: MCP Streamable HTTP DNS-rebinding Origin 403 + valid `request_eip3009_auth` executed on-chain!
	evilReq, _ := http.NewRequest(http.MethodPost, rpcBase+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	evilReq.Header.Set("Origin", "https://"+"malicious.invalid")
	evilReq.Header.Set("Content-Type", "application/json")
	evilResp, err := httpClient.Do(evilReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on evil MCP Origin, got %d", evilResp.StatusCode)
	}

	nonce3009 := "0x" + strings.Repeat("ef", 32)
	mcpBody, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      55,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "request_eip3009_auth",
			"arguments": map[string]any{
				"tokenAddress": fix.USDCAddr,
				"tokenName":    "Test USD Coin",
				"tokenVersion": "2",
				"chainId":      31337,
				"to":           anviltest.Recipient1Addr,
				"valueRaw":     "80000000", // 80 USDC
				"ttlSeconds":   900,
				"nonceHex":     nonce3009,
			},
		},
	})
	mcpReq, _ := http.NewRequest(http.MethodPost, rpcBase+"/mcp", bytes.NewReader(mcpBody))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Authorization", "Bearer "+agentID+":"+agentTok)
	mcpResp, err := httpClient.Do(mcpReq)
	if err != nil {
		t.Fatal(err)
	}
	mcpRaw, _ := io.ReadAll(mcpResp.Body)
	_ = mcpResp.Body.Close()

	var mcpParsed struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpRaw, &mcpParsed); err != nil || len(mcpParsed.Result.Content) == 0 {
		t.Fatalf("decode MCP EIP-3009 reply failed: %v (%s)", err, string(mcpRaw))
	}
	var authRes struct {
		ValidBefore uint64 `json:"validBefore"`
		Outcome     struct {
			Decision     string `json:"decision"`
			SignatureHex string `json:"signatureHex"`
		} `json:"outcome"`
	}
	_ = json.Unmarshal([]byte(mcpParsed.Result.Content[0].Text), &authRes)
	if authRes.Outcome.Decision != "ALLOW" || authRes.Outcome.SignatureHex == "" {
		t.Fatalf("MCP EIP-3009 not allowed: %s", mcpParsed.Result.Content[0].Text)
	}

	r1USDC0 := env.ERC20BalanceOf(fix.USDCAddr, anviltest.Recipient1Addr)
	env.SubmitEIP3009OnChain(fix.USDCAddr, anviltest.SignerAddr, anviltest.Recipient1Addr,
		big.NewInt(80_000_000), 0, authRes.ValidBefore, nonce3009, authRes.Outcome.SignatureHex)
	r1USDC1 := env.ERC20BalanceOf(fix.USDCAddr, anviltest.Recipient1Addr)
	if new(big.Int).Sub(r1USDC1, r1USDC0).Cmp(big.NewInt(80_000_000)) != 0 {
		t.Fatal("on-chain TestUSDC balance did not increase by 80 USDC after MCP EIP-3009 settlement")
	}

	// 7. Loop #6: MCP `asf mcp-stdio --mcp-url` bridge mode against running `asf serve` (R3-02)
	bridgeCmd := exec.Command(binPath, "--config", policyPath, "mcp-stdio", "--agent", agentID, "--mcp-url", rpcBase+"/mcp")
	bridgeCmd.Dir = env.RepoDir
	bridgeCmd.Env = append(os.Environ(),
		"ASF_ADMIN_TOKEN="+adminTok,
		"ASF_AGENT1_TOKEN="+agentTok,
	)
	bridgeCmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"wallet_info","arguments":{}}}` + "\n")
	bridgeOut, err := bridgeCmd.CombinedOutput()
	if err != nil || !strings.Contains(strings.ToLower(string(bridgeOut)), anviltest.SignerAddr) {
		t.Fatalf("asf mcp-stdio --mcp-url bridge failed: %v\n%s", err, string(bridgeOut))
	}

	// 8. Loop #7: High-value 0.75 ETH transfer -> ESCALATE -> `asf approval list` -> `asf approval approve <id>` -> lands on-chain!
	r2Bal0, _ := env.RPC.GetBalance(ctx, anviltest.Recipient2Addr, "latest")
	bigETH := big.NewInt(750_000_000_000_000_000) // 0.75 ETH (> 0.5 ETH escalate_above)
	escRes := callJSONRPC("eth_sendTransaction", []any{map[string]any{
		"to":    anviltest.Recipient2Addr,
		"value": eth.FormatHexBig(bigETH),
	}})
	errObj, _ := escRes["error"].(map[string]any)
	errData, _ := errObj["data"].(map[string]any)
	apprID, _ := errData["approvalId"].(string)
	if apprID == "" {
		t.Fatalf("expected escalated approvalId in RPC error data, got %+v", escRes)
	}

	listCLI, err := runCLI(nil, "--config", policyPath, "approval", "list")
	if err != nil || !strings.Contains(listCLI, apprID) {
		t.Fatalf("asf approval list missing %s: %v\n%s", apprID, err, listCLI)
	}

	apprCLI, err := runCLI(nil, "--config", policyPath, "approval", "approve", apprID)
	if err != nil || !strings.Contains(apprCLI, "APPROVED") {
		t.Fatalf("asf approval approve failed: %v\n%s", err, apprCLI)
	}
	r2Bal1, _ := env.RPC.GetBalance(ctx, anviltest.Recipient2Addr, "latest")
	if new(big.Int).Sub(r2Bal1, r2Bal0).Cmp(bigETH) != 0 {
		t.Fatalf("approved 0.75 ETH did not arrive on-chain: before=%s after=%s", r2Bal0, r2Bal1)
	}

	// 9. Loop #8: `asf freeze` emergency kill switch -> blocks normal transfer -> `asf unfreeze` restores!
	if out, err := runCLI(nil, "--config", policyPath, "freeze", "--reason", "E2E emergency test"); err != nil {
		t.Fatalf("asf freeze failed: %v (%s)", err, out)
	}
	frozenTx := callJSONRPC("eth_sendTransaction", []any{map[string]any{
		"to":    anviltest.Recipient1Addr,
		"value": "0x1000",
	}})
	if frozenTx["error"] == nil {
		t.Fatalf("expected tx to be blocked while frozen, got %+v", frozenTx)
	}
	if out, err := runCLI(nil, "--config", policyPath, "unfreeze"); err != nil {
		t.Fatalf("asf unfreeze failed: %v (%s)", err, out)
	}

	// 10. Loop #9: Embedded Web Console (`GET /`) security headers & unauthenticated Admin API 401
	webResp, err := httpClient.Get(admBase + "/")
	if err != nil {
		t.Fatal(err)
	}
	webHTML, _ := io.ReadAll(webResp.Body)
	_ = webResp.Body.Close()
	if webResp.StatusCode != http.StatusOK || webResp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(string(webHTML), "Agent Sign Firewall") {
		t.Fatalf("embedded Web Console check failed: status=%d XFO=%q", webResp.StatusCode, webResp.Header.Get("X-Frame-Options"))
	}
	unauthAdm, err := httpClient.Get(admBase + "/api/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthAdm.Body.Close()
	if unauthAdm.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /api/v1/status, got %d", unauthAdm.StatusCode)
	}

	// 11. Loop #10: Online `asf audit verify`, stop daemon cleanly, then offline `asf audit verify --offline` against bbolt disk file!
	audOnline, err := runCLI(nil, "--config", policyPath, "audit", "verify")
	if err != nil || !strings.Contains(audOnline, "INTACT") {
		t.Fatalf("online asf audit verify failed: %v\n%s", err, audOnline)
	}

	stopDaemon()
	_ = serveCmd.Wait()

	audOffline, err := runCLI(nil, "--config", policyPath, "--data-dir", dataDir, "audit", "verify", "--offline")
	if err != nil || !strings.Contains(audOffline, "INTACT") {
		t.Fatalf("offline asf audit verify --offline failed: %v\n%s", err, audOffline)
	}
}
