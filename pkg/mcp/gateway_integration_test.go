package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ionix-labs/agent-sign-firewall/internal/anviltest"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/firewall"
	"github.com/ionix-labs/agent-sign-firewall/pkg/mcp"
	"github.com/ionix-labs/agent-sign-firewall/pkg/proxy"
	"github.com/ionix-labs/agent-sign-firewall/pkg/signer"
	"github.com/ionix-labs/agent-sign-firewall/pkg/store"
)

func setupGatewaySuiteE(t *testing.T) (*anviltest.Env, anviltest.DeployedFixtures, *httptest.Server, *mcp.Server, config.AgentPolicy) {
	t.Helper()
	env := anviltest.StartAnvil(t)
	fix := env.DeployFixtures(big.NewInt(10_000_000_000)) // 10,000 USDC

	raw := fmt.Sprintf(`
version: "2.2"
server:
  upstream_rpc_url: "%s"
  admin_token: "admin-secret-token-2026"
  private_key_env: "UNUSED"
  allowed_mcp_origins:
    - "localhost"
    - "127.0.0.1"
allowed_chain_ids: [31337]
strict_allowlist: true
allowed_recipients:
  - "%s"
allowed_contracts:
  - address: "%s"
    name: "TestUSDC"
    allowed_selectors:
      - "0xa9059cbb"
      - "0x095ea7b3"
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
    escalate_above: "500000000000000000"
    hard_per_tx_limit: "2000000000000000000"
    agent_daily_limit: "3000000000000000000"
    global_daily_limit: "5000000000000000000"
  - symbol: "USDC"
    decimals: 6
    contract: "%s"
    escalate_above: "400000000"
    hard_per_tx_limit: "1500000000"
    agent_daily_limit: "3000000000"
    global_daily_limit: "5000000000"
    max_approval: "500000000"
agents:
  - id: "mcp-agent"
    token: "mcp-agent-secret-token"
`, env.RPCURL, anviltest.Recipient1Addr, fix.USDCAddr, fix.USDCAddr, fix.USDCAddr)

	pol, err := config.ParsePolicy([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	sgn, err := signer.NewSignerFromHex(anviltest.SignerPrivKey)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "gw.db"), sgn.AuditHMACKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng := firewall.NewEngine(pol, sgn, env.RPC, st)
	t.Cleanup(func() { eng.Close() })

	mux := http.NewServeMux()
	mcpSrv := mcp.NewServer(eng)
	mux.Handle("/mcp", mcpSrv)
	mux.Handle("/", proxy.NewHandler(eng))

	httpSrv := httptest.NewServer(mux)
	t.Cleanup(httpSrv.Close)

	ag, _ := pol.AgentByID("mcp-agent")
	return env, fix, httpSrv, mcpSrv, ag
}

func TestSuiteE_FailClosedProxyAndMCPStreamableHTTPAndStdio(t *testing.T) {
	env, fix, srv, mcpSrv, agent := setupGatewaySuiteE(t)
	client := &http.Client{Timeout: 8 * time.Second}

	postRPC := func(tok string, payload any) (int, map[string]any) {
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("X-Agent-ID", agent.ID)
			req.Header.Set("X-Agent-Token", tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. JSON-RPC Proxy: Unauthenticated read-only request MUST return 401 Unauthorized (R4-11)
	code401, _ := postRPC("", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber", "params": []any{}})
	if code401 != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated JSON-RPC call, got %d", code401)
	}

	// 1b. Authenticated read-only allowlist method (`eth_chainId`) & controlled `eth_accounts`
	codeOK, chainRes := postRPC(agent.Token, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "eth_chainId", "params": []any{}})
	if codeOK != http.StatusOK || chainRes["result"] != "0x7a69" {
		t.Fatalf("expected eth_chainId=0x7a69, got status=%d body=%+v", codeOK, chainRes)
	}
	_, acctRes := postRPC(agent.Token, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "eth_accounts", "params": []any{}})
	accts, _ := acctRes["result"].([]any)
	if len(accts) != 1 || !strings.EqualFold(accts[0].(string), anviltest.SignerAddr) {
		t.Fatalf("eth_accounts should expose ONLY isolated signer, got %+v", acctRes)
	}

	// 1c. Blocked privileged/downgrade RPC methods (`anvil_setBalance`, `debug_traceCall`, `eth_sign`, `eth_signTypedData` v1, `wallet_sendCalls`)
	for _, blockedMethod := range []string{"anvil_setBalance", "debug_traceCall", "eth_sign", "eth_signTypedData", "eth_signTypedData_v3", "wallet_sendCalls"} {
		_, bRes := postRPC(agent.Token, map[string]any{"jsonrpc": "2.0", "id": 9, "method": blockedMethod, "params": []any{}})
		if bRes["error"] == nil {
			t.Fatalf("expected method %s to be blocked by fail-closed proxy, got %+v", blockedMethod, bRes)
		}
	}

	// 1d. Valid eth_sendTransaction via JSON-RPC Proxy lands on live Anvil
	_, txRes := postRPC(agent.Token, map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "eth_sendTransaction",
		"params": []any{map[string]any{
			"to":    anviltest.Recipient1Addr,
			"value": eth.FormatHexBig(big.NewInt(15_000_000_000_000_000)),
		}},
	})
	txHash, _ := txRes["result"].(string)
	if !strings.HasPrefix(txHash, "0x") {
		t.Fatalf("expected valid txHash from eth_sendTransaction, got %+v", txRes)
	}
	if rcpt := env.WaitReceipt(txHash); rcpt.Status != "0x1" {
		t.Fatalf("proxied tx reverted: %+v", rcpt)
	}

	// 2. MCP Streamable HTTP Security: DNS Rebinding `Origin` -> 403 Forbidden & Simple-POST form Content-Type -> 415
	evilOrigin := "https://" + "evil-attacker.invalid"
	reqEvil, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqEvil.Header.Set("Origin", evilOrigin)
	reqEvil.Header.Set("Content-Type", "application/json")
	reqEvil.Header.Set("Authorization", "Bearer "+agent.ID+":"+agent.Token)
	respEvil, err := client.Do(reqEvil)
	if err != nil {
		t.Fatal(err)
	}
	_ = respEvil.Body.Close()
	if respEvil.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-origin DNS rebinding attempt, got %d", respEvil.StatusCode)
	}

	reqForm, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqForm.Header.Set("Content-Type", "text/plain")
	reqForm.Header.Set("Authorization", "Bearer "+agent.ID+":"+agent.Token)
	respForm, err := client.Do(reqForm)
	if err != nil {
		t.Fatal(err)
	}
	_ = respForm.Body.Close()
	if respForm.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 Unsupported Media Type for Simple-POST text/plain, got %d", respForm.StatusCode)
	}

	// 2b. MCP tools/list pinned SHA-256 manifest + tools/call live ERC-20 transfer, escalation & unlimited approve block
	callMCP := func(payload map[string]any) map[string]any {
		b, _ := json.Marshal(payload)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+agent.ID+":"+agent.Token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("MCP HTTP status %d: %s", resp.StatusCode, string(raw))
		}
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}

	listOut := callMCP(map[string]any{"jsonrpc": "2.0", "id": 101, "method": "tools/list"})
	resMap, _ := listOut["result"].(map[string]any)
	if resMap["toolManifestHash"] != mcpSrv.ManifestHash() {
		t.Fatalf("toolManifestHash mismatch: got %v, want %s", resMap["toolManifestHash"], mcpSrv.ManifestHash())
	}

	// Execute 120 USDC transfer via MCP `request_transfer` (with `idempotencyKey`) and verify live TestUSDC balance increases ONCE even on retry!
	usdcBefore := env.ERC20BalanceOf(fix.USDCAddr, anviltest.Recipient1Addr)
	mcpTransferReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      102,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "request_transfer",
			"arguments": map[string]any{
				"to":             anviltest.Recipient1Addr,
				"amountRaw":      "120000000",
				"tokenAddress":   fix.USDCAddr,
				"chainId":        31337,
				"idempotencyKey": "mcp-idem-usdc-120",
			},
		},
	}
	xferOut := callMCP(mcpTransferReq)
	toolBody := extractMCPTextJSON(t, xferOut)
	if toolBody["decision"] != "ALLOW" {
		t.Fatalf("expected MCP USDC transfer ALLOW, got %+v", toolBody)
	}
	env.WaitReceipt(toolBody["txHash"].(string))

	// Retry exact same MCP `request_transfer` with `idempotencyKey: "mcp-idem-usdc-120"` -> returns cached txHash with 0 extra USDC deducted!
	xferRetryOut := callMCP(mcpTransferReq)
	retryBody := extractMCPTextJSON(t, xferRetryOut)
	if retryBody["txHash"] != toolBody["txHash"] || retryBody["idempotentReplay"] != true {
		t.Fatalf("expected MCP idempotent replay with identical txHash, got %+v", retryBody)
	}
	usdcAfter := env.ERC20BalanceOf(fix.USDCAddr, anviltest.Recipient1Addr)
	if delta := new(big.Int).Sub(usdcAfter, usdcBefore); delta.Cmp(big.NewInt(120_000_000)) != 0 {
		t.Fatalf("MCP USDC transfer on-chain delta = %s, want exact 120000000 (no retry double-spend!)", delta)
	}

	// Over-auto-threshold (600 USDC > 400 USDC escalate_above) -> ESCALATE
	escMCP := callMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      103,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "request_transfer",
			"arguments": map[string]any{
				"to":           anviltest.Recipient1Addr,
				"amountRaw":    "600000000",
				"tokenAddress": fix.USDCAddr,
			},
		},
	})
	escBody := extractMCPTextJSON(t, escMCP)
	if escBody["decision"] != "ESCALATE" || escBody["approvalId"] == "" {
		t.Fatalf("expected MCP 600 USDC transfer to ESCALATE, got %+v", escBody)
	}

	// 3. MCP `stdio` transport: clean newline-delimited JSON-RPC with zero stdout noise
	stdioIn := bytes.NewBufferString(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
			`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wallet_info","arguments":{}}}` + "\n",
	)
	var stdioOut bytes.Buffer
	if err := mcpSrv.ServeStdio(context.Background(), agent, stdioIn, &stdioOut); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(stdioOut.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected exact 2 JSON-RPC response lines on stdio (notification suppressed), got %d:\n%s", len(lines), stdioOut.String())
	}
	for i, ln := range lines {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(ln), &parsed); err != nil {
			t.Fatalf("stdio line %d is not clean JSON: %v (%s)", i, err, ln)
		}
	}
}

func extractMCPTextJSON(t *testing.T, rpcReply map[string]any) map[string]any {
	t.Helper()
	res, _ := rpcReply["result"].(map[string]any)
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("empty MCP content: %+v", rpcReply)
	}
	first, _ := content[0].(map[string]any)
	txt, _ := first["text"].(string)
	var out map[string]any
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatalf("parse MCP tool text JSON failed: %v\ntext=%s", err, txt)
	}
	return out
}
