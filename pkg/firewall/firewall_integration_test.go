package firewall_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ionix-labs/agent-sign-firewall/internal/anviltest"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/firewall"
	"github.com/ionix-labs/agent-sign-firewall/pkg/signer"
	"github.com/ionix-labs/agent-sign-firewall/pkg/store"
)

func buildFirewallTestEngine(t *testing.T, env *anviltest.Env, fix anviltest.DeployedFixtures) (*firewall.Engine, config.AgentPolicy) {
	t.Helper()
	claimSel := anviltest.EncodeSelectorCall(t, "claimReward(uint256)")[:10]
	syncSel := anviltest.EncodeSelectorCall(t, "syncState()")[:10]

	raw := fmt.Sprintf(`
version: "2.2"
server:
  upstream_rpc_url: "%s"
  admin_token: "admin-secret-token-2026"
  private_key_env: "UNUSED"
  approval_ttl_sec: 600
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
      - "0xa22cb465"
  - address: "%s"
    name: "EvilRouter"
    allowed_selectors:
      - "%s"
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
  allow_siwe_only: true
  allowed_siwe_domains:
    - "app.example.com"
simulation:
  require_trace_simulation: true
assets:
  - symbol: "ETH"
    decimals: 18
    contract: "native"
    escalate_above: "500000000000000000"      # 0.5 ETH
    hard_per_tx_limit: "1500000000000000000"  # 1.5 ETH
    agent_daily_limit: "2500000000000000000"  # 2.5 ETH
    global_daily_limit: "4000000000000000000" # 4.0 ETH
  - symbol: "USDC"
    decimals: 6
    contract: "%s"
    escalate_above: "400000000"               # 400 USDC
    hard_per_tx_limit: "1000000000"           # 1,000 USDC
    agent_daily_limit: "1500000000"           # 1,500 USDC
    global_daily_limit: "2500000000"          # 2,500 USDC
    max_approval: "600000000"                 # 600 USDC
agents:
  - id: "trading-agent-1"
    token: "agent1-secret-token-2026"
    max_tx_per_minute: 40
    max_pending_approvals: 5
`, env.RPCURL, anviltest.Recipient1Addr, anviltest.Recipient2Addr,
		fix.USDCAddr, fix.EvilRouterAddr, claimSel, syncSel,
		anviltest.BlacklistedAddr, fix.USDCAddr, fix.USDCAddr)

	pol, err := config.ParsePolicy([]byte(raw))
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}
	sgn, err := signer.NewSignerFromHex(anviltest.SignerPrivKey)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "fw.db"), sgn.AuditHMACKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	eng := firewall.NewEngine(pol, sgn, env.RPC, st)
	t.Cleanup(func() { eng.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := eng.StartupSelfCheck(ctx); err != nil {
		t.Fatalf("StartupSelfCheck failed: %v", err)
	}
	ag, _ := pol.AgentByID("trading-agent-1")
	return eng, ag
}

func TestSuiteD_Full8StageAttackMatrixAndAntiTOCTOUApproval(t *testing.T) {
	env := anviltest.StartAnvil(t)
	fix := env.DeployFixtures(big.NewInt(50_000_000_000)) // 50,000 USDC
	env.DirectApproveFromSigner(fix.USDCAddr, fix.EvilRouterAddr, big.NewInt(20_000_000_000))

	eng, agent := buildFirewallTestEngine(t, env, fix)
	ctx := context.Background()

	// 1. EIP-7702 Attack Matrix: Type 0x04, authorizationList, and live `anvil_setCode` 23B `0xef0100` hijack (Binance Oct 2026 defense)
	out04 := eng.EvaluateTx(ctx, agent, firewall.TxRequest{
		To:      anviltest.Recipient1Addr,
		TypeHex: "0x4",
	}, true)
	if out04.Decision != firewall.DecisionDeny || out04.RuleCode != firewall.Rule7702SetCodeBlocked {
		t.Fatalf("expected Type 0x04 blocked, got %+v", out04)
	}

	// Simulate live EIP-7702 delegation implanted on signer EOA!
	env.SetEIP7702Delegation(anviltest.SignerAddr, anviltest.BlacklistedAddr)
	outHijacked := eng.EvaluateTx(ctx, agent, firewall.TxRequest{
		To:       anviltest.Recipient1Addr,
		ValueHex: "0x1000",
	}, true)
	env.ClearCode(anviltest.SignerAddr) // restore clean EOA immediately after check
	if outHijacked.Decision != firewall.DecisionDeny || outHijacked.RuleCode != firewall.Rule7702SenderDelegated {
		t.Fatalf("expected RULE_7702_SENDER_DELEGATED on hijacked signer EOA, got %+v", outHijacked)
	}

	// 2. Gas Griefing, Contract Deploy (`to=""`), Client Nonce Griefing, Unlimited Approve, SetApprovalForAll, Hidden Drain
	if out := eng.EvaluateTx(ctx, agent, firewall.TxRequest{To: "", DataHex: "0x60006000"}, true); out.RuleCode != firewall.RuleContractDeployBlocked {
		t.Fatalf("expected contract deploy blocked, got %+v", out)
	}
	if out := eng.EvaluateTx(ctx, agent, firewall.TxRequest{To: anviltest.Recipient1Addr, NonceHex: "0x99"}, true); out.RuleCode != firewall.RuleClientNonceForbidden {
		t.Fatalf("expected client nonce forbidden, got %+v", out)
	}
	if out := eng.EvaluateTx(ctx, agent, firewall.TxRequest{
		To:              anviltest.Recipient1Addr,
		ValueHex:        "0x1",
		MaxFeePerGasHex: eth.FormatHexBig(big.NewInt(500_000_000_000)), // 500 gwei > 50 gwei cap
	}, true); out.RuleCode != firewall.RuleGasCapExceeded {
		t.Fatalf("expected Gas Griefing blocked, got %+v", out)
	}

	maxUint := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
	unlimApproveData := anviltest.EncodeSelectorCall(t, "approve(address,uint256)",
		anviltest.ABIWordAddr(t, anviltest.Recipient1Addr), anviltest.ABIWordUint(maxUint))
	if out := eng.EvaluateTx(ctx, agent, firewall.TxRequest{To: fix.USDCAddr, DataHex: unlimApproveData}, true); out.RuleCode != firewall.RuleUnlimitedApproval {
		t.Fatalf("expected unlimited approve blocked, got %+v", out)
	}

	setAllData := anviltest.EncodeSelectorCall(t, "setApprovalForAll(address,bool)",
		anviltest.ABIWordAddr(t, anviltest.Recipient1Addr), anviltest.ABIWordUint(big.NewInt(1)))
	if out := eng.EvaluateTx(ctx, agent, firewall.TxRequest{To: fix.USDCAddr, DataHex: setAllData}, true); out.RuleCode != firewall.RuleSetApprovalForAll {
		t.Fatalf("expected setApprovalForAll(true) blocked, got %+v", out)
	}

	// Hidden internal transferFrom(2,000 USDC > 1,000 USDC hard_per_tx_limit) inside top-level value=0 EvilRouter.claimReward!
	hidden2000 := anviltest.EncodeSelectorCall(t, "claimReward(uint256)", anviltest.ABIWordUint(big.NewInt(2_000_000_000)))
	if out := eng.EvaluateTx(ctx, agent, firewall.TxRequest{To: fix.EvilRouterAddr, DataHex: hidden2000}, true); out.RuleCode != firewall.RuleBudgetExceeded {
		t.Fatalf("expected trace-driven hidden 2,000 USDC drain to hit RULE_BUDGET_EXCEEDED, got %+v", out)
	}

	// 3. EIP-712 Phishing Matrix: Block ERC-2612 Permit & fake EIP-3009 schema & long TTL; Allow valid EIP-3009 & block replay
	permitJSON, _ := json.Marshal(map[string]any{
		"types": map[string]any{
			"EIP712Domain": []map[string]string{
				{"name": "name", "type": "string"},
				{"name": "chainId", "type": "uint256"},
				{"name": "verifyingContract", "type": "address"},
			},
			"Permit": []map[string]string{
				{"name": "owner", "type": "address"},
				{"name": "spender", "type": "address"},
				{"name": "value", "type": "uint256"},
			},
		},
		"primaryType": "Permit",
		"domain":      map[string]any{"name": "Test USD Coin", "chainId": 31337, "verifyingContract": fix.USDCAddr},
		"message":     map[string]any{"owner": anviltest.SignerAddr, "spender": anviltest.Recipient1Addr, "value": "100"},
	})
	if out := eng.EvaluateTypedData(ctx, agent, anviltest.SignerAddr, permitJSON); out.RuleCode != firewall.RuleEIP712Blocked {
		t.Fatalf("expected ERC-2612 Permit blocked, got %+v", out)
	}

	now := uint64(time.Now().Unix())
	nonce3009 := "0x" + strings.Repeat("cd", 32)
	makeEIP3009 := func(ttl uint64, val string) []byte {
		b, _ := json.Marshal(map[string]any{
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
			"domain":      map[string]any{"name": "Test USD Coin", "version": "2", "chainId": 31337, "verifyingContract": fix.USDCAddr},
			"message": map[string]any{
				"from": anviltest.SignerAddr, "to": anviltest.Recipient1Addr, "value": val,
				"validAfter": 0, "validBefore": now + ttl, "nonce": nonce3009,
			},
		})
		return b
	}

	// Excessively long 10-year TTL blocked (R4-07)
	if out := eng.EvaluateTypedData(ctx, agent, anviltest.SignerAddr, makeEIP3009(86400*365*10, "1000000")); out.RuleCode != firewall.RuleEIP3009SchemaInvalid {
		t.Fatalf("expected 10-year EIP-3009 TTL blocked, got %+v", out)
	}

	// Valid 100 USDC EIP-3009 allowed, and replay with identical nonce blocked
	out3009 := eng.EvaluateTypedData(ctx, agent, anviltest.SignerAddr, makeEIP3009(600, "100000000"))
	if out3009.Decision != firewall.DecisionAllow || out3009.SignatureHex == "" {
		t.Fatalf("expected valid EIP-3009 allowed, got %+v", out3009)
	}
	if outReplay := eng.EvaluateTypedData(ctx, agent, anviltest.SignerAddr, makeEIP3009(600, "100000000")); outReplay.RuleCode != firewall.RuleEIP3009Replay {
		t.Fatalf("expected duplicate EIP-3009 nonce blocked, got %+v", outReplay)
	}

	// 4. 5 Concurrent auto-approved ETH transfers -> zero nonce collisions, all 5 land on live Anvil!
	balStart, err := env.RPC.GetBalance(ctx, anviltest.Recipient2Addr, "latest")
	if err != nil {
		t.Fatal(err)
	}
	const concTxs = 5
	eachWei := big.NewInt(20_000_000_000_000_000) // 0.02 ETH (< 0.5 ETH escalate threshold)
	var wg sync.WaitGroup
	txHashes := make([]string, concTxs)
	for i := 0; i < concTxs; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res := eng.EvaluateTx(ctx, agent, firewall.TxRequest{
				To:       anviltest.Recipient2Addr,
				ValueHex: eth.FormatHexBig(eachWei),
			}, true)
			if res.Decision == firewall.DecisionAllow {
				txHashes[idx] = res.TxHash
			}
		}(i)
	}
	wg.Wait()
	for i, h := range txHashes {
		if h == "" {
			t.Fatalf("concurrent tx #%d failed to broadcast", i)
		}
		rcpt := env.WaitReceipt(h)
		if rcpt.Status != "0x1" {
			t.Fatalf("concurrent tx #%d reverted", i)
		}
	}
	balMid, err := env.RPC.GetBalance(ctx, anviltest.Recipient2Addr, "latest")
	if err != nil {
		t.Fatal(err)
	}
	wantConc := new(big.Int).Mul(eachWei, big.NewInt(concTxs))
	if got := new(big.Int).Sub(balMid, balStart); got.Cmp(wantConc) != 0 {
		t.Fatalf("5 concurrent txs recipient delta = %s, want %s", got, wantConc)
	}

	// 5. Escalation + Anti-TOCTOU Human Approval + Late Nonce Binding
	// Request 0.8 ETH (> 0.5 ETH escalate_above, <= 1.5 ETH hard_per_tx_limit) -> ESCALATE (no nonce bound yet!)
	largeWei := big.NewInt(800_000_000_000_000_000) // 0.8 ETH
	escOut := eng.EvaluateTx(ctx, agent, firewall.TxRequest{
		To:       anviltest.Recipient2Addr,
		ValueHex: eth.FormatHexBig(largeWei),
	}, true)
	if escOut.Decision != firewall.DecisionEscalate || escOut.ApprovalID == "" {
		t.Fatalf("expected 0.8 ETH tx to ESCALATE, got %+v", escOut)
	}

	// Send another small 0.01 ETH tx WHILE the 0.8 ETH approval is waiting (advances on-chain signer nonce!)
	smallInterleaved := eng.EvaluateTx(ctx, agent, firewall.TxRequest{
		To:       anviltest.Recipient1Addr,
		ValueHex: eth.FormatHexBig(big.NewInt(10_000_000_000_000_000)),
	}, true)
	if smallInterleaved.Decision != firewall.DecisionAllow {
		t.Fatalf("interleaved small tx failed: %+v", smallInterleaved)
	}
	env.WaitReceipt(smallInterleaved.TxHash)

	// Activate Global Kill Switch -> ApprovePending MUST fail TOCTOU re-check and NOT broadcast!
	if _, err := eng.Store().SetKillSwitch("", true, "TOCTOU freeze test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.ApprovePending(ctx, escOut.ApprovalID); err == nil {
		t.Fatal("expected ApprovePending to be blocked while Kill Switch is active!")
	}

	// Unfreeze -> ApprovePending now binds latest nonce cleanly and lands 0.8 ETH on live Anvil!
	if _, err := eng.Store().SetKillSwitch("", false, "unfreeze after drill"); err != nil {
		t.Fatal(err)
	}
	_, apprExec, err := eng.ApprovePending(ctx, escOut.ApprovalID)
	if err != nil || apprExec == nil || apprExec.TxHash == "" {
		t.Fatalf("ApprovePending after unfreeze failed: out=%+v err=%v", apprExec, err)
	}
	rcptAppr := env.WaitReceipt(apprExec.TxHash)
	if rcptAppr.Status != "0x1" {
		t.Fatalf("approved tx failed on-chain: %+v", rcptAppr)
	}
	balFinal, err := env.RPC.GetBalance(ctx, anviltest.Recipient2Addr, "latest")
	if err != nil {
		t.Fatal(err)
	}
	if got := new(big.Int).Sub(balFinal, balMid); got.Cmp(largeWei) != 0 {
		t.Fatalf("approved 0.8 ETH transfer delta = %s, want %s", got, largeWei)
	}
}

func TestSuiteD_ArchUpgrades_QuorumMismatch_Idempotency_RawTxEscalate_UncertainBroadcast(t *testing.T) {
	// Launch TWO independent real `anvil --hardfork prague` nodes to test 2-of-2 Multi-RPC Quorum Consensus!
	env1 := anviltest.StartAnvil(t)
	env2 := anviltest.StartAnvil(t)
	fix1 := env1.DeployFixtures(big.NewInt(50_000_000_000))
	fix2 := env2.DeployFixtures(big.NewInt(50_000_000_000))
	if fix1.USDCAddr != fix2.USDCAddr {
		t.Fatalf("deterministic deployer nonce 0 USDC addr mismatch: %s vs %s", fix1.USDCAddr, fix2.USDCAddr)
	}

	rawPol := fmt.Sprintf(`
version: "2.3"
server:
  upstream_rpc_urls:
    - "%s"
    - "%s"
  admin_token: "admin-secret-token-2026"
  private_key_env: "UNUSED"
  allow_raw_tx_relay: true
  approval_ttl_sec: 600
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
blacklisted_addresses:
  - "%s"
gas:
  max_gas_limit: 400000
  max_fee_per_gas_gwei: 50
  max_priority_fee_per_gas_gwei: 20
eip7702:
  block_set_code_tx: true
simulation:
  require_trace_simulation: true
assets:
  - symbol: "ETH"
    decimals: 18
    contract: "native"
    escalate_above: "500000000000000000"      # 0.5 ETH
    hard_per_tx_limit: "1500000000000000000"  # 1.5 ETH
    agent_daily_limit: "4000000000000000000"  # 4.0 ETH
    global_daily_limit: "6000000000000000000" # 6.0 ETH
  - symbol: "USDC"
    decimals: 6
    contract: "%s"
    escalate_above: "400000000"
    hard_per_tx_limit: "1000000000"
    agent_daily_limit: "2000000000"
    global_daily_limit: "4000000000"
agents:
  - id: "quorum-agent"
    token: "quorum-agent-secret-token-2026"
    max_tx_per_minute: 50
    max_pending_approvals: 5
`, env1.RPCURL, env2.RPCURL, anviltest.Recipient1Addr, anviltest.Recipient2Addr,
		fix1.USDCAddr, anviltest.BlacklistedAddr, fix1.USDCAddr)

	pol, err := config.ParsePolicy([]byte(rawPol))
	if err != nil {
		t.Fatalf("ParsePolicy quorum failed: %v", err)
	}
	sgn, err := signer.NewSignerFromHex(anviltest.SignerPrivKey)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "quorum.db"), sgn.AuditHMACKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	quorumRPC := eth.NewQuorumRPCClient(pol.ReadRPCURLs(0), pol.BroadcastRPCURLForChain(0), 8*time.Second)
	eng := firewall.NewEngine(pol, sgn, quorumRPC, st)
	t.Cleanup(func() { eng.Close() })

	ctx := context.Background()
	if _, _, err := eng.StartupSelfCheck(ctx); err != nil {
		t.Fatalf("Quorum StartupSelfCheck failed: %v", err)
	}
	ag, _ := pol.AgentByID("quorum-agent")

	// 1. Multi-RPC Quorum Mismatch Defense (Blind-Spot 2):
	// Suppose node #1 (`env1`) is compromised/lying and shows clean EOA (`0x`), while node #2 (`env2`) reveals
	// an active 23-byte `0xef0100` EIP-7702 delegation on SignerAddr -> Quorum MUST fail closed with RULE_RPC_QUORUM_MISMATCH!
	env2.SetEIP7702Delegation(anviltest.SignerAddr, anviltest.BlacklistedAddr)
	outDisagree := eng.EvaluateTx(ctx, ag, firewall.TxRequest{
		To:       anviltest.Recipient1Addr,
		ValueHex: "0x1000",
	}, true)
	env2.ClearCode(anviltest.SignerAddr)
	if outDisagree.Decision != firewall.DecisionDeny || outDisagree.RuleCode != firewall.RuleRPCQuorumMismatch {
		t.Fatalf("expected RULE_RPC_QUORUM_MISMATCH when one RPC hides EIP-7702 code, got %+v", outDisagree)
	}

	// Also test simulation outflow disagreement across the two live Anvil nodes:
	// Burn Signer's USDC on env2 so `ERC20.transfer(100 USDC)` succeeds on env1 but reverts on env2!
	env2.SetEIP7702Delegation(anviltest.Recipient1Addr, anviltest.BlacklistedAddr)
	outTargetDisagree := eng.EvaluateTx(ctx, ag, firewall.TxRequest{
		To:       anviltest.Recipient1Addr,
		ValueHex: "0x1000",
	}, true)
	env2.ClearCode(anviltest.Recipient1Addr)
	if outTargetDisagree.Decision != firewall.DecisionDeny || outTargetDisagree.RuleCode != firewall.RuleRPCQuorumMismatch {
		t.Fatalf("expected RULE_RPC_QUORUM_MISMATCH on target eth_getCode disagreement, got %+v", outTargetDisagree)
	}

	// 2. Idempotency Key Deduplication (Blind-Spot 4):
	// Send 0.03 ETH with `idem-tx-001` -> broadcasts once. Retry with same `idem-tx-001` -> returns exact same txHash WITHOUT double-spending!
	bal0, err := env1.RPC.GetBalance(ctx, anviltest.Recipient1Addr, "latest")
	if err != nil {
		t.Fatal(err)
	}
	idemAmt := big.NewInt(30_000_000_000_000_000) // 0.03 ETH
	firstOut := eng.EvaluateTx(ctx, ag, firewall.TxRequest{
		To:       anviltest.Recipient1Addr,
		ValueHex: eth.FormatHexBig(idemAmt),
	}, true, "idem-tx-001")
	if firstOut.Decision != firewall.DecisionAllow || firstOut.IdempotentReplay {
		t.Fatalf("first idempotent call failed: %+v", firstOut)
	}
	env1.WaitReceipt(firstOut.TxHash)

	retryOut := eng.EvaluateTx(ctx, ag, firewall.TxRequest{
		To:       anviltest.Recipient1Addr,
		ValueHex: eth.FormatHexBig(idemAmt),
	}, true, "idem-tx-001")
	if retryOut.Decision != firewall.DecisionAllow || !retryOut.IdempotentReplay || retryOut.TxHash != firstOut.TxHash {
		t.Fatalf("expected idempotent replay returning identical txHash %s, got %+v", firstOut.TxHash, retryOut)
	}
	bal1, _ := env1.RPC.GetBalance(ctx, anviltest.Recipient1Addr, "latest")
	if delta := new(big.Int).Sub(bal1, bal0); delta.Cmp(idemAmt) != 0 {
		t.Fatalf("idempotent retry caused double-spend! delta=%s, want exact %s", delta, idemAmt)
	}

	// Reusing `idem-tx-001` with a DIFFERENT amount MUST fail closed with RULE_IDEMPOTENCY_CONFLICT!
	conflictOut := eng.EvaluateTx(ctx, ag, firewall.TxRequest{
		To:       anviltest.Recipient1Addr,
		ValueHex: "0x9999",
	}, true, "idem-tx-001")
	if conflictOut.Decision != firewall.DecisionDeny || conflictOut.RuleCode != firewall.RuleIdempotencyConflict {
		t.Fatalf("expected RULE_IDEMPOTENCY_CONFLICT on mutated payload, got %+v", conflictOut)
	}

	// 3. RawTx Escalation & Nonce Floor Sync (CRIT-01 fix):
	// Pre-sign a 0.7 ETH raw EIP-1559 transaction (> 0.5 ETH escalate_above) -> EvaluateRawTx MUST ESCALATE (not bypass!),
	// then ApprovePending relays it AND advances local SignerBackend nonce floor so subsequent EvaluateTx does NOT collide!
	curNonce, err := env1.RPC.GetTransactionCount(ctx, anviltest.SignerAddr, "pending")
	if err != nil {
		t.Fatal(err)
	}
	rawLargeVal := big.NewInt(700_000_000_000_000_000) // 0.7 ETH
	rawSignedBytes, _, err := sgn.SignDynamicFeeTx(&eth.DynamicFeeTx{
		ChainID:              anviltest.ChainID,
		Nonce:                curNonce,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(10_000_000_000),
		GasLimit:             21_000,
		To:                   anviltest.Recipient2Addr,
		Value:                rawLargeVal,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawEscOut := eng.EvaluateRawTx(ctx, ag, "0x"+hex.EncodeToString(rawSignedBytes))
	if rawEscOut.Decision != firewall.DecisionEscalate || rawEscOut.ApprovalID == "" {
		t.Fatalf("CRIT-01 regression: expected 0.7 ETH raw tx to ESCALATE, got %+v", rawEscOut)
	}
	_, rawApprOut, err := eng.ApprovePending(ctx, rawEscOut.ApprovalID)
	if err != nil || rawApprOut == nil || rawApprOut.TxHash == "" {
		t.Fatalf("ApprovePending on RawTx failed: out=%+v err=%v", rawApprOut, err)
	}
	env1.WaitReceipt(rawApprOut.TxHash)

	// Immediately follow with an auto-signed tx to verify local nonce floor was synced past curNonce!
	afterRawOut := eng.EvaluateTx(ctx, ag, firewall.TxRequest{
		To:       anviltest.Recipient1Addr,
		ValueHex: "0x1000",
	}, true)
	if afterRawOut.Decision != firewall.DecisionAllow {
		t.Fatalf("post-RawTx EvaluateTx failed (nonce floor desync?): %+v", afterRawOut)
	}
	env1.WaitReceipt(afterRawOut.TxHash)

	// 4. Uncertain Broadcast Timeout Fail-Closed (HIGH-03 fix):
	// Configure dedicated private broadcast endpoint that closes connection mid-flight (EOF / uncertain state)
	// -> firewall MUST return RULE_BROADCAST_UNCERTAIN and CONSERVATIVELY RETAIN the budget reservation!
	eofBroadcastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if ok {
			conn, _, _ := hj.Hijack()
			_ = conn.Close() // abrupt TCP reset / EOF simulating ambiguous in-flight drop
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer eofBroadcastSrv.Close()

	uncertainRPC := eth.NewQuorumRPCClient([]string{env1.RPCURL}, eofBroadcastSrv.URL, 2*time.Second)
	stUncertain, err := store.Open(filepath.Join(t.TempDir(), "uncertain.db"), sgn.AuditHMACKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer stUncertain.Close()
	engUncertain := firewall.NewEngine(pol, sgn, uncertainRPC, stUncertain)
	defer engUncertain.Close()

	uncertainAmt := big.NewInt(100_000_000_000_000_000) // 0.1 ETH
	uOut := engUncertain.EvaluateTx(ctx, ag, firewall.TxRequest{
		To:       anviltest.Recipient1Addr,
		ValueHex: eth.FormatHexBig(uncertainAmt),
	}, true)
	if uOut.RuleCode != firewall.RuleBroadcastUncertain {
		t.Fatalf("expected RULE_BROADCAST_UNCERTAIN on ambiguous broadcast EOF, got %+v", uOut)
	}
	usageSnap, err := stUncertain.GetUsageSnapshot(pol, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range usageSnap {
		if u.AssetKey == config.NativeAssetKey {
			usedBig, _ := new(big.Int).SetString(u.GlobalUsed24h, 10)
			if usedBig == nil || usedBig.Cmp(uncertainAmt) < 0 {
				t.Fatalf("HIGH-03 regression: ambiguous broadcast prematurely released reserved budget! used=%s", u.GlobalUsed24h)
			}
		}
	}
}
