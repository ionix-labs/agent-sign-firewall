package simulator

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"

	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
)

// RiskCode enumerates deterministic violations discovered during pre-sign EVM simulation.
type RiskCode string

const (
	RiskNone                    RiskCode = ""
	RiskSimulationRevert        RiskCode = "RULE_SIMULATION_REVERT"
	RiskTraceUnavailable        RiskCode = "RULE_TRACE_UNAVAILABLE"
	RiskDangerousOpcode         RiskCode = "RULE_SIMULATION_DANGEROUS_OPCODE"
	RiskUnauthorizedDelegate    RiskCode = "RULE_SIMULATION_DELEGATECALL"
	RiskBlacklistedInternalFlow RiskCode = "RULE_BLACKLISTED_INTERNAL_FLOW"
	RiskHiddenUnlimitedApproval RiskCode = "RULE_UNLIMITED_APPROVAL"
	RiskHiddenSetApprovalForAll RiskCode = "RULE_SET_APPROVAL_FOR_ALL"
	RiskHiddenOnchainPermit     RiskCode = "RULE_ONCHAIN_PERMIT_BLOCKED"
	RiskUnconfiguredAssetFlow   RiskCode = "RULE_UNCONFIGURED_ASSET_OUTFLOW"
	RiskTarget7702Delegated     RiskCode = "RULE_TARGET_7702_DELEGATED"
	RiskRPCQuorumMismatch       RiskCode = "RULE_RPC_QUORUM_MISMATCH"
)

// Finding describes one concrete risk detected inside the simulated execution tree.
type Finding struct {
	Code    RiskCode `json:"code"`
	Message string   `json:"message"`
}

// SimulationResult summarizes pre-sign execution, dual-source (CallTree + Event Logs) asset outflows,
// and any security violations discovered across internal frames.
type SimulationResult struct {
	BlockTagUsed  string              `json:"blockTagUsed"`
	TraceExecuted bool                `json:"traceExecuted"`
	TraceDegraded bool                `json:"traceDegraded,omitempty"`
	QuorumCount   int                 `json:"quorumCount"`
	Reverted      bool                `json:"reverted"`
	RevertDetail  string              `json:"revertDetail,omitempty"`
	AssetOutflows map[string]*big.Int `json:"assetOutflows"` // assetKey ("native" or lowercased token addr) -> raw amount
	Findings      []Finding           `json:"findings,omitempty"`
}

// FirstViolation returns the highest-priority blocking finding, if any.
func (r *SimulationResult) FirstViolation() *Finding {
	if len(r.Findings) == 0 {
		return nil
	}
	return &r.Findings[0]
}

// Simulator executes pre-sign eth_call + debug_traceCall(callTracer, withLog=true) against 1..N quorum EVM RPCs.
type Simulator struct {
	rpc *eth.RPCClient
}

// New creates a Simulator bound to an upstream (single or multi-quorum) EVM RPC client.
func New(rpcClient *eth.RPCClient) *Simulator {
	return &Simulator{rpc: rpcClient}
}

// Simulate executes pre-sign checks for a transaction from signerAddr:
// 1. Target EIP-7702 delegation check on `to` across all quorum RPCs at `"pending"` (R4-04, R4-05);
// 2. Multi-RPC quorum `eth_call` + `debug_traceCall(callTracer, withLog=true)` (P1 Untrusted-RPC Quorum Defense);
// 3. Reverted sub-frame pruning (R4-01), internal target EIP-7702 delegation audit (CRIT-03), internal Permit/Permit2
//    & malformed calldata blocking (CRIT-03), CallTree + Event Logs dual-source max accounting (R4-02), and unconfigured asset blocking (R4-03).
func (s *Simulator) Simulate(ctx context.Context, pol *config.Policy, signerAddr string, msg eth.CallMsg) (*SimulationResult, error) {
	endpoints := s.rpc.ReadEndpoints()
	if len(endpoints) <= 1 {
		return s.simulateOnReplica(ctx, s.rpc, pol, signerAddr, msg, 1)
	}

	// Multi-RPC Quorum Consensus: run simulation against all configured read replicas in parallel
	// and fail closed (`RULE_RPC_QUORUM_MISMATCH`) if any replica disagrees on revert status, findings, or asset outflows!
	type repOut struct {
		res *SimulationResult
		err error
	}
	outs := make([]repOut, len(endpoints))
	var wg sync.WaitGroup
	for i := range endpoints {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, err := s.simulateOnReplica(ctx, s.rpc.ReplicaClient(idx), pol, signerAddr, msg, len(endpoints))
			outs[idx] = repOut{res: r, err: err}
		}(i)
	}
	wg.Wait()

	for i, o := range outs {
		if o.err != nil {
			if errors.Is(o.err, eth.ErrRPCQuorumMismatch) {
				return &SimulationResult{
					BlockTagUsed:  "pending",
					QuorumCount:   len(endpoints),
					AssetOutflows: make(map[string]*big.Int),
					Findings:      []Finding{{Code: RiskRPCQuorumMismatch, Message: o.err.Error()}},
				}, nil
			}
			return nil, fmt.Errorf("quorum replica[%d] simulation error: %w", i, o.err)
		}
	}

	primary := outs[0].res
	for i := 1; i < len(outs); i++ {
		other := outs[i].res
		if reason := diffSimulationQuorum(primary, other, i); reason != "" {
			return &SimulationResult{
				BlockTagUsed:  primary.BlockTagUsed,
				TraceExecuted: primary.TraceExecuted,
				QuorumCount:   len(endpoints),
				AssetOutflows: primary.AssetOutflows,
				Findings: []Finding{{
					Code:    RiskRPCQuorumMismatch,
					Message: fmt.Sprintf("multi-RPC quorum simulation mismatch (replica 0 vs %d): %s", i, reason),
				}},
			}, nil
		}
	}
	return primary, nil
}

func diffSimulationQuorum(a, b *SimulationResult, idx int) string {
	if a.Reverted != b.Reverted {
		return fmt.Sprintf("revert status disagrees (%v vs %v on replica %d)", a.Reverted, b.Reverted, idx)
	}
	av := a.FirstViolation()
	bv := b.FirstViolation()
	if (av == nil) != (bv == nil) {
		return "policy violation presence disagrees across quorum RPCs"
	}
	if av != nil && bv != nil && av.Code != bv.Code {
		return fmt.Sprintf("violation code disagrees (%s vs %s)", av.Code, bv.Code)
	}
	if len(a.AssetOutflows) != len(b.AssetOutflows) {
		return fmt.Sprintf("asset outflow count disagrees (%d vs %d)", len(a.AssetOutflows), len(b.AssetOutflows))
	}
	for k, va := range a.AssetOutflows {
		vb, ok := b.AssetOutflows[k]
		if !ok || va.Cmp(vb) != 0 {
			return fmt.Sprintf("asset %s outflow disagrees (%v vs %v)", k, va, vb)
		}
	}
	return ""
}

func (s *Simulator) simulateOnReplica(
	ctx context.Context,
	replicaRPC *eth.RPCClient,
	pol *config.Policy,
	signerAddr string,
	msg eth.CallMsg,
	quorumCount int,
) (*SimulationResult, error) {
	signerLower := strings.ToLower(strings.TrimSpace(signerAddr))
	toLower := strings.ToLower(strings.TrimSpace(msg.To))

	res := &SimulationResult{
		BlockTagUsed:  "pending",
		QuorumCount:   quorumCount,
		AssetOutflows: make(map[string]*big.Int),
	}
	addFinding := func(code RiskCode, detail string) {
		res.Findings = append(res.Findings, Finding{Code: code, Message: detail})
	}

	// 1. Target EIP-7702 check on top-level `to` using full quorum `s.rpc.GetCode`
	checked7702Targets := make(map[string]bool)
	if toLower != "" {
		checked7702Targets[toLower] = true
		code, err := s.rpc.GetCode(ctx, toLower, "pending")
		if err != nil {
			if errors.Is(err, eth.ErrRPCQuorumMismatch) {
				addFinding(RiskRPCQuorumMismatch, err.Error())
				return res, nil
			}
			return nil, fmt.Errorf("simulator eth_getCode(%s): %w", toLower, err)
		}
		if delegate, ok := eth.ExtractEIP7702Delegate(code); ok {
			if !pol.Is7702DelegateAllowed(delegate) {
				addFinding(RiskTarget7702Delegated,
					fmt.Sprintf("target %s has active EIP-7702 delegation to unauthorized address %s", toLower, delegate))
				return res, nil
			}
		}
	}

	// 2. eth_call pre-flight revert check at "pending"
	if _, err := replicaRPC.EthCall(ctx, msg, "pending"); err != nil {
		res.Reverted = true
		res.RevertDetail = err.Error()
		addFinding(RiskSimulationRevert, fmt.Sprintf("pre-sign eth_call reverted: %v", err))
		return res, nil
	}

	// 3. Deep debug_traceCall(callTracer, withLog=true)
	rootFrame, tagUsed, err := replicaRPC.DebugTraceCall(ctx, msg)
	if err != nil {
		if pol.Simulation.RequireTraceSimulation {
			addFinding(RiskTraceUnavailable,
				fmt.Sprintf("debug_traceCall unavailable and require_trace_simulation=true (fail-closed): %v", err))
			return res, nil
		}
		res.TraceDegraded = true
		return res, nil
	}

	res.TraceExecuted = true
	res.BlockTagUsed = tagUsed

	if rootFrame.Error != "" {
		res.Reverted = true
		res.RevertDetail = rootFrame.Error
		if rootFrame.RevertReason != "" {
			res.RevertDetail += " (" + rootFrame.RevertReason + ")"
		}
		addFinding(RiskSimulationRevert, "trace root frame reverted: "+res.RevertDetail)
		return res, nil
	}

	callOutflows := make(map[string]*big.Int)
	logOutflows := make(map[string]*big.Int)
	internalTargets := make(map[string]bool)

	var walkFrame func(frame *eth.CallTraceFrame, parentReverted bool)
	walkFrame = func(frame *eth.CallTraceFrame, parentReverted bool) {
		if frame == nil {
			return
		}
		op := strings.ToUpper(strings.TrimSpace(frame.Type))
		frameFrom := strings.ToLower(strings.TrimSpace(frame.From))
		frameTo := strings.ToLower(strings.TrimSpace(frame.To))
		isReverted := parentReverted || strings.TrimSpace(frame.Error) != ""

		// Dangerous opcodes are ALWAYS flagged even inside reverted sub-frames
		switch op {
		case "CALLCODE", "SELFDESTRUCT", "SUICIDE", "CREATE", "CREATE2":
			addFinding(RiskDangerousOpcode, fmt.Sprintf("forbidden internal opcode %s -> %s", op, frameTo))
		case "DELEGATECALL":
			if !pol.IsDelegateCallAllowed(frameTo) {
				addFinding(RiskUnauthorizedDelegate,
					fmt.Sprintf("unauthorized internal DELEGATECALL from %s to %s", frameFrom, frameTo))
			}
		}

		if !isReverted && op != "STATICCALL" {
			if frameTo != "" {
				if pol.IsBlacklisted(frameTo) {
					addFinding(RiskBlacklistedInternalFlow,
						fmt.Sprintf("internal %s touched blacklisted address %s", op, frameTo))
				}
				if !checked7702Targets[frameTo] && frameTo != signerLower {
					internalTargets[frameTo] = true
				}
			}

			// A. Native value outflow from signer
			if frameFrom == signerLower && (op == "CALL" || op == "") {
				if val, err := eth.ParseHexBig(frame.Value); err == nil && val.Sign() > 0 {
					addBig(callOutflows, config.NativeAssetKey, val)
				}
			}

			// B. Calldata-based token movement / hidden approval / hidden Permit2 check (CRIT-03)
			if rawIn, err := eth.ParseHexBytes(frame.Input); err == nil && len(rawIn) >= 4 && frameTo != "" {
				dec, derr := eth.DecodeCalldata(frameTo, big.NewInt(0), rawIn)
				if derr != nil {
					// Known critical selector with malformed/extra smuggled trailing bytes inside sub-call -> fail closed!
					addFinding(RiskDangerousOpcode, fmt.Sprintf("malformed internal calldata on %s: %v", frameTo, derr))
				} else if dec != nil {
					if dec.SpenderOrTo != "" && pol.IsBlacklisted(dec.SpenderOrTo) {
						addFinding(RiskBlacklistedInternalFlow,
							fmt.Sprintf("internal call %s targeted blacklisted address %s", dec.Kind, dec.SpenderOrTo))
					}
					switch dec.Kind {
					case eth.CallKindOnchainPermit:
						// Block internal on-chain Permit / Permit2 invocations touching signer's funds/allowances (CRIT-03)
						if frameFrom == signerLower || strings.ToLower(dec.From) == signerLower {
							addFinding(RiskHiddenOnchainPermit,
								fmt.Sprintf("internal on-chain Permit/Permit2 call (%s) touching signer on %s", dec.Selector, frameTo))
						}
					case eth.CallKindERC20Transfer:
						if frameFrom == signerLower && dec.Amount != nil && dec.Amount.Sign() > 0 {
							if pol.Asset(frameTo) == nil {
								addFinding(RiskUnconfiguredAssetFlow,
									fmt.Sprintf("outflow of unconfigured token %s (%s units)", frameTo, dec.Amount.String()))
							} else {
								addBig(callOutflows, frameTo, dec.Amount)
							}
						}
					case eth.CallKindERC20TransferFrom:
						if strings.ToLower(dec.From) == signerLower && dec.Amount != nil && dec.Amount.Sign() > 0 {
							if pol.Asset(frameTo) == nil {
								addFinding(RiskUnconfiguredAssetFlow,
									fmt.Sprintf("internal transferFrom on unconfigured token %s (%s units)", frameTo, dec.Amount.String()))
							} else {
								addBig(callOutflows, frameTo, dec.Amount)
							}
						}
					case eth.CallKindERC20Approve:
						if frameFrom == signerLower && dec.Amount != nil && dec.Amount.Sign() > 0 {
							assetCfg := pol.Asset(frameTo)
							if assetCfg == nil {
								addFinding(RiskUnconfiguredAssetFlow,
									fmt.Sprintf("approval on unconfigured token/NFT %s", frameTo))
							} else if dec.IsUnlimited || dec.Amount.Cmp(assetCfg.MaxApproval) > 0 {
								addFinding(RiskHiddenUnlimitedApproval,
									fmt.Sprintf("approval %s on %s exceeds max_approval %s", dec.Amount.String(), frameTo, assetCfg.MaxApproval.String()))
							} else {
								addBig(callOutflows, frameTo, dec.Amount)
							}
						}
					case eth.CallKindERC721SetApproval:
						if frameFrom == signerLower && dec.ApprovedBool {
							addFinding(RiskHiddenSetApprovalForAll,
								fmt.Sprintf("setApprovalForAll(true) on %s for operator %s", frameTo, dec.SpenderOrTo))
						}
					}
				}
			}

			// C. Event-log dual-source accounting
			for _, lg := range frame.Logs {
				inspectTraceLog(pol, signerLower, lg, logOutflows, addFinding)
			}
		}

		for i := range frame.Calls {
			walkFrame(&frame.Calls[i], isReverted)
		}
	}

	walkFrame(rootFrame, false)

	// 4. Inspect all deduplicated internal sub-call targets for hidden EIP-7702 `0xef0100` delegations (CRIT-03)
	for subTarget := range internalTargets {
		code, cerr := s.rpc.GetCode(ctx, subTarget, "pending")
		if cerr != nil {
			if errors.Is(cerr, eth.ErrRPCQuorumMismatch) {
				addFinding(RiskRPCQuorumMismatch, cerr.Error())
				break
			}
			return nil, fmt.Errorf("simulator internal target eth_getCode(%s): %w", subTarget, cerr)
		}
		if delegate, ok := eth.ExtractEIP7702Delegate(code); ok && !pol.Is7702DelegateAllowed(delegate) {
			addFinding(RiskTarget7702Delegated,
				fmt.Sprintf("internal call target %s has active EIP-7702 delegation to unauthorized %s", subTarget, delegate))
		}
	}

	allKeys := make(map[string]bool)
	for k := range callOutflows {
		allKeys[k] = true
	}
	for k := range logOutflows {
		allKeys[k] = true
	}
	for k := range allKeys {
		res.AssetOutflows[k] = maxBig(callOutflows[k], logOutflows[k])
	}

	return res, nil
}

func inspectTraceLog(
	pol *config.Policy,
	signerLower string,
	lg eth.TraceLog,
	logOutflows map[string]*big.Int,
	addFinding func(RiskCode, string),
) {
	if len(lg.Topics) < 3 {
		return
	}
	tokenAddr := strings.ToLower(strings.TrimSpace(lg.Address))
	topic0 := strings.ToLower(strings.TrimSpace(lg.Topics[0]))
	if topic0 != eth.TopicTransfer && topic0 != eth.TopicApproval {
		return
	}

	t1Bytes, err1 := eth.ParseHexBytes(lg.Topics[1])
	t2Bytes, err2 := eth.ParseHexBytes(lg.Topics[2])
	if err1 != nil || err2 != nil || len(t1Bytes) != 32 || len(t2Bytes) != 32 {
		return
	}
	fromOrOwner, err1 := eth.StrictABIAddress(t1Bytes)
	toOrSpender, err2 := eth.StrictABIAddress(t2Bytes)
	if err1 != nil || err2 != nil {
		return
	}
	if strings.ToLower(fromOrOwner) != signerLower {
		return
	}
	if pol.IsBlacklisted(toOrSpender) {
		addFinding(RiskBlacklistedInternalFlow,
			fmt.Sprintf("event log on %s transferred/approved to blacklisted %s", tokenAddr, toOrSpender))
	}

	if len(lg.Topics) >= 4 {
		addFinding(RiskUnconfiguredAssetFlow,
			fmt.Sprintf("ERC-721 NFT transfer/approval detected on %s", tokenAddr))
		return
	}

	dataBytes, err := eth.ParseHexBytes(lg.Data)
	if err != nil || len(dataBytes) < 32 {
		return
	}
	amt := new(big.Int).SetBytes(dataBytes[:32])
	if amt.Sign() <= 0 {
		return
	}

	assetCfg := pol.Asset(tokenAddr)
	if assetCfg == nil {
		addFinding(RiskUnconfiguredAssetFlow,
			fmt.Sprintf("event log detected outflow/approval of unconfigured asset %s (%s units)", tokenAddr, amt.String()))
		return
	}
	if topic0 == eth.TopicApproval {
		if amt.Cmp(eth.TwoPow255) >= 0 || amt.Cmp(assetCfg.MaxApproval) > 0 {
			addFinding(RiskHiddenUnlimitedApproval,
				fmt.Sprintf("Approval event %s on %s exceeds max_approval %s", amt.String(), tokenAddr, assetCfg.MaxApproval.String()))
			return
		}
	}
	addBig(logOutflows, tokenAddr, amt)
}

func addBig(m map[string]*big.Int, key string, delta *big.Int) {
	if delta == nil || delta.Sign() <= 0 {
		return
	}
	cur, ok := m[key]
	if !ok {
		m[key] = new(big.Int).Set(delta)
		return
	}
	cur.Add(cur, delta)
}

func maxBig(a, b *big.Int) *big.Int {
	if a == nil && b == nil {
		return big.NewInt(0)
	}
	if a == nil {
		return new(big.Int).Set(b)
	}
	if b == nil {
		return new(big.Int).Set(a)
	}
	if a.Cmp(b) >= 0 {
		return new(big.Int).Set(a)
	}
	return new(big.Int).Set(b)
}
