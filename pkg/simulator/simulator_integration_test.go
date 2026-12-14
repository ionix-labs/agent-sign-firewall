package simulator_test

import (
	"context"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/ionix-labs/agent-sign-firewall/internal/anviltest"
	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/simulator"
)

func buildSimTestPolicy(t *testing.T, rpcURL, usdcAddr, routerAddr string, includeUSDCAsset bool) *config.Policy {
	t.Helper()
	usdcAssetYAML := ""
	if includeUSDCAsset {
		usdcAssetYAML = fmt.Sprintf(`
  - symbol: "USDC"
    decimals: 6
    contract: "%s"
    escalate_above: "500000000"
    hard_per_tx_limit: "2000000000"
    agent_daily_limit: "5000000000"
    global_daily_limit: "10000000000"
    max_approval: "1000000000"`, usdcAddr)
	}

	raw := fmt.Sprintf(`
version: "2.2"
server:
  upstream_rpc_url: "%s"
  admin_token: "admin-secret-token-2026"
  private_key_env: "UNUSED"
allowed_chain_ids: [31337]
strict_allowlist: true
allowed_recipients:
  - "%s"
allowed_contracts:
  - address: "%s"
    name: "EvilRouter"
    allow_any_selector: true
blacklisted_addresses:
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
    global_daily_limit: "5000000000000000000"%s
agents:
  - id: "agent-1"
    token: "agent-secret-token-1234"
`, rpcURL, anviltest.Recipient1Addr, routerAddr, anviltest.BlacklistedAddr, usdcAssetYAML)

	pol, err := config.ParsePolicy([]byte(raw))
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}
	return pol
}

func TestSuiteB_DeepTraceSimulationAndDualSourceAccounting(t *testing.T) {
	env := anviltest.StartAnvil(t)
	fixtures := env.DeployFixtures(big.NewInt(20_000_000_000)) // 20,000 USDC

	// Pre-approve EvilRouter for 10,000 USDC to simulate dangerous legacy allowance on an EOA
	env.DirectApproveFromSigner(fixtures.USDCAddr, fixtures.EvilRouterAddr, big.NewInt(10_000_000_000))

	pol := buildSimTestPolicy(t, env.RPCURL, fixtures.USDCAddr, fixtures.EvilRouterAddr, true)
	sim := simulator.New(env.RPC)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Hidden internal transferFrom inside top-level value=0 claimReward(500 USDC)
	hiddenAmt := big.NewInt(500_000_000)
	claimData := anviltest.EncodeSelectorCall(t, "claimReward(uint256)", anviltest.ABIWordUint(hiddenAmt))
	res1, err := sim.Simulate(ctx, pol, anviltest.SignerAddr, eth.CallMsg{
		From:  anviltest.SignerAddr,
		To:    fixtures.EvilRouterAddr,
		Value: "0x0",
		Data:  claimData,
	})
	if err != nil {
		t.Fatalf("Simulate claimReward failed: %v", err)
	}
	if v := res1.FirstViolation(); v != nil {
		t.Fatalf("unexpected violation on claimReward: %+v", v)
	}
	gotOut := res1.AssetOutflows[fixtures.USDCAddr]
	if gotOut == nil || gotOut.Cmp(hiddenAmt) != 0 {
		t.Fatalf("simulated hidden USDC outflow = %v, want %s", gotOut, hiddenAmt)
	}

	// 2. Non-standard deduction method `settleCustom -> TestUSDC.pullFee` captured via Event Logs (R4-02)!
	feeAmt := big.NewInt(333_000_000)
	customData := anviltest.EncodeSelectorCall(t, "settleCustom(uint256)", anviltest.ABIWordUint(feeAmt))
	res2, err := sim.Simulate(ctx, pol, anviltest.SignerAddr, eth.CallMsg{
		From:  anviltest.SignerAddr,
		To:    fixtures.EvilRouterAddr,
		Value: "0x0",
		Data:  customData,
	})
	if err != nil {
		t.Fatalf("Simulate settleCustom failed: %v", err)
	}
	if got := res2.AssetOutflows[fixtures.USDCAddr]; got == nil || got.Cmp(feeAmt) != 0 {
		t.Fatalf("event-log dual-source USDC outflow = %v, want %s", got, feeAmt)
	}

	// 3. Reverted try/catch sub-frame pruning (R4-01): reverted 900 USDC must NOT be added to actual 150 USDC!
	revertedAmt := big.NewInt(900_000_000)
	actualAmt := big.NewInt(150_000_000)
	tryData := anviltest.EncodeSelectorCall(t, "partialTryCatch(uint256,uint256)",
		anviltest.ABIWordUint(revertedAmt), anviltest.ABIWordUint(actualAmt))
	res3, err := sim.Simulate(ctx, pol, anviltest.SignerAddr, eth.CallMsg{
		From:  anviltest.SignerAddr,
		To:    fixtures.EvilRouterAddr,
		Value: "0x0",
		Data:  tryData,
	})
	if err != nil {
		t.Fatalf("Simulate partialTryCatch failed: %v", err)
	}
	if got := res3.AssetOutflows[fixtures.USDCAddr]; got == nil || got.Cmp(actualAmt) != 0 {
		t.Fatalf("reverted sub-frame was not pruned! got outflow=%v, want exact %s", got, actualAmt)
	}

	// 4. Unauthorized internal DELEGATECALL inside EvilRouter.syncState()
	syncData := anviltest.EncodeSelectorCall(t, "syncState()")
	res4, err := sim.Simulate(ctx, pol, anviltest.SignerAddr, eth.CallMsg{
		From: anviltest.SignerAddr,
		To:   fixtures.EvilRouterAddr,
		Data: syncData,
	})
	if err != nil {
		t.Fatal(err)
	}
	if v := res4.FirstViolation(); v == nil || v.Code != simulator.RiskUnauthorizedDelegate {
		t.Fatalf("expected RULE_SIMULATION_DELEGATECALL, got %+v", v)
	}

	// 5. Unconfigured token outflow fail-closed (R4-03)
	polNoUSDC := buildSimTestPolicy(t, env.RPCURL, fixtures.USDCAddr, fixtures.EvilRouterAddr, false)
	res5, err := sim.Simulate(ctx, polNoUSDC, anviltest.SignerAddr, eth.CallMsg{
		From: anviltest.SignerAddr,
		To:   fixtures.EvilRouterAddr,
		Data: claimData,
	})
	if err != nil {
		t.Fatal(err)
	}
	if v := res5.FirstViolation(); v == nil || v.Code != simulator.RiskUnconfiguredAssetFlow {
		t.Fatalf("expected RULE_UNCONFIGURED_ASSET_OUTFLOW, got %+v", v)
	}

	// 6. Top-level deterministic revert intercepted by eth_call
	revData := anviltest.EncodeSelectorCall(t, "alwaysRevert()")
	res6, err := sim.Simulate(ctx, pol, anviltest.SignerAddr, eth.CallMsg{
		From: anviltest.SignerAddr,
		To:   fixtures.EvilRouterAddr,
		Data: revData,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res6.Reverted || res6.FirstViolation() == nil || res6.FirstViolation().Code != simulator.RiskSimulationRevert {
		t.Fatalf("expected RULE_SIMULATION_REVERT, got %+v", res6)
	}

	// 7. Whitelisted target hijacked with 23-byte EIP-7702 `0xef0100` code (R4-04)
	env.SetEIP7702Delegation(anviltest.Recipient1Addr, anviltest.BlacklistedAddr)
	defer env.ClearCode(anviltest.Recipient1Addr)

	res7, err := sim.Simulate(ctx, pol, anviltest.SignerAddr, eth.CallMsg{
		From:  anviltest.SignerAddr,
		To:    anviltest.Recipient1Addr,
		Value: "0x100",
	})
	if err != nil {
		t.Fatal(err)
	}
	if v := res7.FirstViolation(); v == nil || v.Code != simulator.RiskTarget7702Delegated {
		t.Fatalf("expected RULE_TARGET_7702_DELEGATED, got %+v", v)
	}
}
