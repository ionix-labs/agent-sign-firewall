package firewall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/signer"
	"github.com/ionix-labs/agent-sign-firewall/pkg/simulator"
	"github.com/ionix-labs/agent-sign-firewall/pkg/store"
)

// DecisionType enumerates deterministic firewall outcomes.
type DecisionType string

const (
	DecisionAllow    DecisionType = "ALLOW"
	DecisionDeny     DecisionType = "DENY"
	DecisionEscalate DecisionType = "ESCALATE"
)

// Rule codes returned in structured denials/audits.
const (
	RuleAllowed                  = "RULE_ALLOWED"
	RuleAuthFailed               = "RULE_AUTH_FAILED"
	RuleKillSwitchActive         = "RULE_KILL_SWITCH_ACTIVE"
	RuleSignerMismatch           = "RULE_SIGNER_MISMATCH"
	RuleClientNonceForbidden     = "RULE_CLIENT_NONCE_FORBIDDEN"
	RuleDangerousMethodBlocked   = "RULE_DANGEROUS_METHOD_BLOCKED"
	RulePersonalSignBlocked      = "RULE_PERSONAL_SIGN_BLOCKED"
	RuleRawTxRelayDisabled       = "RULE_RAW_TX_RELAY_DISABLED"
	Rule7702SetCodeBlocked       = "RULE_7702_SETCODE_BLOCKED"
	Rule7702SenderDelegated      = "RULE_7702_SENDER_DELEGATED"
	RuleTarget7702Delegated      = "RULE_TARGET_7702_DELEGATED"
	RuleRPCQuorumMismatch        = "RULE_RPC_QUORUM_MISMATCH"
	RuleChainNotAllowed          = "RULE_CHAIN_NOT_ALLOWED"
	RuleContractDeployBlocked    = "RULE_CONTRACT_DEPLOY_BLOCKED"
	RuleBlacklistedTarget        = "RULE_BLACKLISTED_TARGET"
	RuleTargetNotWhitelisted     = "RULE_TARGET_NOT_WHITELISTED"
	RuleSelectorNotAllowed       = "RULE_SELECTOR_NOT_ALLOWED"
	RuleGasCapExceeded           = "RULE_GAS_CAP_EXCEEDED"
	RuleMalformedCalldata        = "RULE_MALFORMED_CALLDATA"
	RuleUnlimitedApproval        = "RULE_UNLIMITED_APPROVAL"
	RuleSetApprovalForAll        = "RULE_SET_APPROVAL_FOR_ALL"
	RuleNFTApprovalBlocked       = "RULE_NFT_APPROVAL_BLOCKED"
	RuleOnchainPermitBlocked     = "RULE_ONCHAIN_PERMIT_BLOCKED"
	RuleWrappedNativeBlocked     = "RULE_WRAPPED_NATIVE_BLOCKED"
	RuleEIP712Blocked            = "RULE_EIP712_BLOCKED"
	RuleEIP3009SchemaInvalid     = "RULE_EIP3009_SCHEMA_INVALID"
	RuleEIP3009Replay            = "RULE_EIP3009_REPLAY"
	RuleRateLimitExceeded        = "RULE_RATE_LIMIT_EXCEEDED"
	RuleBudgetExceeded           = "RULE_BUDGET_EXCEEDED"
	RuleApprovalQueueFull        = "RULE_APPROVAL_QUEUE_FULL"
	RuleEscalatedPendingApproval = "RULE_ESCALATED_PENDING_APPROVAL"
	RuleIdempotencyConflict      = "RULE_IDEMPOTENCY_CONFLICT"
	RuleBroadcastUncertain       = "RULE_BROADCAST_UNCERTAIN"
	RuleUpstreamError            = "RULE_UPSTREAM_ERROR"
)

// TxRequest captures an unsigned transaction request from JSON-RPC or MCP.
type TxRequest struct {
	ChainID           uint64           `json:"chainId,omitempty"`
	From              string           `json:"from,omitempty"`
	To                string           `json:"to,omitempty"`
	ValueHex          string           `json:"value,omitempty"`
	DataHex           string           `json:"data,omitempty"`
	InputHex          string           `json:"input,omitempty"` // Alias used by ethers/viem
	GasHex            string           `json:"gas,omitempty"`
	GasPriceHex       string           `json:"gasPrice,omitempty"`
	MaxFeePerGasHex   string           `json:"maxFeePerGas,omitempty"`
	MaxPriorityFeeHex string           `json:"maxPriorityFeePerGas,omitempty"`
	NonceHex          string           `json:"nonce,omitempty"`
	TypeHex           string           `json:"type,omitempty"`
	AuthorizationList []map[string]any `json:"authorizationList,omitempty"`
}

// EvalOutcome is the structured result of evaluating any signing/broadcast request.
type EvalOutcome struct {
	Decision         DecisionType                `json:"decision"`
	RuleCode         string                      `json:"ruleCode"`
	Reason           string                      `json:"reason"`
	HumanSummary     string                      `json:"humanSummary,omitempty"`
	ApprovalID       string                      `json:"approvalId,omitempty"`
	TxHash           string                      `json:"txHash,omitempty"`
	RawSignedHex     string                      `json:"rawSignedHex,omitempty"`
	SignatureHex     string                      `json:"signatureHex,omitempty"`
	IdempotentReplay bool                        `json:"idempotentReplay,omitempty"`
	Simulation       *simulator.SimulationResult `json:"simulation,omitempty"`
}

// Engine executes the 8-stage deterministic security pipeline across single/multi-chain quorum RPCs.
type Engine struct {
	mu          sync.RWMutex
	policy      *config.Policy
	signer      signer.SignerBackend
	defaultRPC  *eth.RPCClient
	chainRPCs   map[uint64]*eth.RPCClient
	chainSims   map[uint64]*simulator.Simulator
	defaultSim  *simulator.Simulator
	store       *store.Store
	webhookJobs chan webhookEvent
	closeOnce   sync.Once
}

type webhookEvent struct {
	Timestamp int64  `json:"timestamp"`
	AgentID   string `json:"agentId"`
	Decision  string `json:"decision"`
	RuleCode  string `json:"ruleCode"`
	Summary   string `json:"summary"`
	Ref       string `json:"ref,omitempty"`
}

// NewEngine wires the policy, SignerBackend, multi-chain quorum RPC routers, trace simulators, and bbolt ACID store.
func NewEngine(pol *config.Policy, sgn signer.SignerBackend, defaultRPC *eth.RPCClient, st *store.Store) *Engine {
	if defaultRPC == nil {
		defaultRPC = eth.NewQuorumRPCClient(pol.ReadRPCURLs(0), pol.BroadcastRPCURLForChain(0), 12*time.Second)
	}
	chainRPCs := make(map[uint64]*eth.RPCClient, len(pol.AllowedChainIDs))
	chainSims := make(map[uint64]*simulator.Simulator, len(pol.AllowedChainIDs))
	for _, cid := range pol.AllowedChainIDs {
		rc := defaultRPC
		if pol.HasChainRPCOverride(cid) {
			rc = eth.NewQuorumRPCClient(pol.ReadRPCURLs(cid), pol.BroadcastRPCURLForChain(cid), 12*time.Second)
		}
		chainRPCs[cid] = rc
		chainSims[cid] = simulator.New(rc)
	}

	e := &Engine{
		policy:      pol,
		signer:      sgn,
		defaultRPC:  defaultRPC,
		chainRPCs:   chainRPCs,
		chainSims:   chainSims,
		defaultSim:  simulator.New(defaultRPC),
		store:       st,
		webhookJobs: make(chan webhookEvent, 64),
	}
	go e.webhookWorker()
	return e
}

func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		close(e.webhookJobs)
	})
}

func (e *Engine) Policy() *config.Policy      { e.mu.RLock(); defer e.mu.RUnlock(); return e.policy }
func (e *Engine) SignerAddress() string       { return e.signer.Address() }
func (e *Engine) Store() *store.Store         { return e.store }
func (e *Engine) UpstreamRPC() *eth.RPCClient { return e.defaultRPC }

// RPCForChain resolves the per-chain quorum/private-broadcast RPCClient (falling back to defaultRPC).
func (e *Engine) RPCForChain(chainID uint64) *eth.RPCClient {
	if chainID != 0 {
		if rc, ok := e.chainRPCs[chainID]; ok && rc != nil {
			return rc
		}
	}
	return e.defaultRPC
}

func (e *Engine) simForChain(chainID uint64) *simulator.Simulator {
	if chainID != 0 {
		if sim, ok := e.chainSims[chainID]; ok && sim != nil {
			return sim
		}
	}
	return e.defaultSim
}

// VerifyAuditLog verifies the forward-secure ratcheted HMAC-SHA256 audit chain on demand by re-deriving from SignerBackend.
func (e *Engine) VerifyAuditLog() (total int, tamperedSeq uint64, err error) {
	seed := e.signer.AuditHMACKey()
	defer func() {
		for i := range seed {
			seed[i] = 0
		}
	}()
	return e.store.VerifyAuditChainWithSeed(seed)
}

// StartupSelfCheck enforces fail-closed boot invariants:
// 1. Verify forward-secure ratcheted HMAC-SHA256 audit chain integrity & wipe initial root seed from Store memory;
// 2. Restore persistent bbolt nonce floors into SignerBackend (defending against lagging RPC accidental replacement);
// 3. Verify upstream quorum eth_chainId is in allowed_chain_ids;
// 4. Probe quorum eth_getCode(signer, "pending") for active EIP-7702 delegation status.
func (e *Engine) StartupSelfCheck(ctx context.Context) (chainID uint64, delegatedTo string, err error) {
	if _, seq, verr := e.VerifyAuditLog(); verr != nil {
		return 0, "", fmt.Errorf("boot aborted: audit chain verification failed at seq %d: %w", seq, verr)
	}
	// Wipe root seed from Store memory so future Store memory dumps only contain ratcheted K_{N+1}!
	e.store.WipeRootSeed()

	if floors, ferr := e.store.LoadNonceFloors(e.signer.Address()); ferr == nil {
		for cid, floor := range floors {
			e.signer.SyncNonceFloor(cid, floor)
		}
	}

	pol := e.Policy()
	cid, err := e.defaultRPC.ChainID(ctx)
	if err != nil {
		return 0, "", fmt.Errorf("boot aborted: upstream eth_chainId failed: %w", err)
	}
	if !pol.IsChainAllowed(cid) {
		return 0, "", fmt.Errorf("boot aborted: upstream chainId %d is not in policy allowed_chain_ids", cid)
	}
	code, err := e.RPCForChain(cid).GetCode(ctx, e.signer.Address(), "pending")
	if err != nil {
		return 0, "", fmt.Errorf("boot aborted: upstream eth_getCode(%s) failed: %w", e.signer.Address(), err)
	}
	statusNote := fmt.Sprintf("startup ok: chainId=%d eip7702=CLEAN quorum=%d", cid, len(e.RPCForChain(cid).ReadEndpoints()))
	if del, isDel := eth.ExtractEIP7702Delegate(code); isDel {
		delegatedTo = del
		statusNote = fmt.Sprintf("startup alert: chainId=%d signer has EIP-7702 code -> %s", cid, del)
	}
	_, _ = e.store.AppendAudit("SYSTEM", "STARTUP_SELF_CHECK", "SYSTEM", "BOOT_VERIFIED", statusNote, "", "")
	return cid, delegatedTo, nil
}

// CheckSignerEIP7702Health inspects live signer account code across quorum RPCs at `"pending"`.
func (e *Engine) CheckSignerEIP7702Health(ctx context.Context, chainID ...uint64) (clean bool, delegate string, err error) {
	var cid uint64
	if len(chainID) > 0 {
		cid = chainID[0]
	}
	code, err := e.RPCForChain(cid).GetCode(ctx, e.signer.Address(), "pending")
	if err != nil {
		return false, "", err
	}
	del, isDel := eth.ExtractEIP7702Delegate(code)
	if !isDel {
		return true, "", nil
	}
	if e.Policy().Is7702DelegateAllowed(del) {
		return true, del, nil
	}
	return false, del, nil
}

// AuthenticateAgent validates agentID + agentToken in constant time.
func (e *Engine) AuthenticateAgent(agentID, token string) (config.AgentPolicy, error) {
	pol := e.Policy()
	ag, ok := pol.AgentByID(strings.TrimSpace(agentID))
	if !ok {
		return config.AgentPolicy{}, fmt.Errorf("unknown agent %q", agentID)
	}
	if subtle.ConstantTimeCompare([]byte(ag.Token), []byte(strings.TrimSpace(token))) != 1 {
		return config.AgentPolicy{}, fmt.Errorf("invalid token for agent %q", agentID)
	}
	return ag, nil
}

func (e *Engine) DenyDangerousMethod(agentID, method, detail string) *EvalOutcome {
	msg := fmt.Sprintf("RPC method %q is blocked by fail-closed policy", method)
	if detail != "" {
		msg += ": " + detail
	}
	return e.deny(agentID, method, RuleDangerousMethodBlocked, msg, "")
}

// EvaluatePersonalSign enforces stage 1 + stage 2 SIWE domain-locked personal_sign rules.
func (e *Engine) EvaluatePersonalSign(ctx context.Context, agent config.AgentPolicy, rawMessage []byte) *EvalOutcome {
	if out := e.checkKillSwitch(agent.ID, "personal_sign"); out != nil {
		return out
	}
	pol := e.Policy()
	if !pol.EIP712.AllowSIWEOnly {
		return e.deny(agent.ID, "personal_sign", RulePersonalSignBlocked,
			"arbitrary personal_sign is disabled (allow_siwe_only=false)", "")
	}
	text := string(rawMessage)
	if !isValidSIWEMessage(text, e.signer.Address(), pol.EIP712.AllowedSIWEDomains) {
		return e.deny(agent.ID, "personal_sign", RulePersonalSignBlocked,
			"personal_sign payload does not match an allowed domain-locked EIP-4361 SIWE message", "")
	}
	if clean, del, err := e.CheckSignerEIP7702Health(ctx); err != nil {
		code := RuleUpstreamError
		if errors.Is(err, eth.ErrRPCQuorumMismatch) {
			code = RuleRPCQuorumMismatch
		}
		return e.deny(agent.ID, "personal_sign", code, "eth_getCode failed: "+err.Error(), "")
	} else if !clean {
		return e.deny(agent.ID, "personal_sign", Rule7702SenderDelegated,
			fmt.Sprintf("CRITICAL: signer EOA is delegated via EIP-7702 to unauthorized %s", del), "")
	}

	sig, err := e.signer.SignPersonalMessage(rawMessage)
	if err != nil {
		return e.deny(agent.ID, "personal_sign", RuleUpstreamError, err.Error(), "")
	}
	dig := sha256Hex(rawMessage)
	_, _ = e.store.AppendAudit(agent.ID, "personal_sign", string(DecisionAllow), RuleAllowed, "SIWE domain-locked login signed", dig, sig[:18])
	return &EvalOutcome{
		Decision:     DecisionAllow,
		RuleCode:     RuleAllowed,
		Reason:       "SIWE message signed",
		SignatureHex: sig,
	}
}

func isValidSIWEMessage(msg, signerAddr string, allowedDomains []string) bool {
	if !strings.Contains(msg, "wants you to sign in with your Ethereum account:") || !strings.Contains(msg, "URI:") || !strings.Contains(msg, "Nonce:") {
		return false
	}
	if !strings.Contains(strings.ToLower(msg), strings.ToLower(signerAddr)) {
		return false
	}
	lines := strings.Split(strings.ReplaceAll(msg, "\r\n", "\n"), "\n")
	if len(lines) < 2 {
		return false
	}
	firstLine := lines[0]
	for _, dom := range allowedDomains {
		dom = strings.TrimSpace(dom)
		if dom != "" && strings.HasPrefix(firstLine, dom+" wants you to sign in with your Ethereum account:") {
			return true
		}
	}
	return false
}

// SimulateOnly runs non-mutating stages 1–7 for MCP `policy_check` / `simulate_tx` tools.
func (e *Engine) SimulateOnly(ctx context.Context, agent config.AgentPolicy, req TxRequest) *EvalOutcome {
	dig := computeTxRequestDigest(req, false)
	prep, out := e.validateStages1To7Tx(ctx, agent, req, "simulate_tx", dig, false)
	if out != nil {
		return out
	}
	return &EvalOutcome{
		Decision:     DecisionAllow,
		RuleCode:     RuleAllowed,
		Reason:       "pre-flight policy & simulation passed (dry-run)",
		HumanSummary: prep.humanSummary,
		Simulation:   prep.simRes,
	}
}

// EvaluateTx executes the full 8-stage pipeline with optional persistent idempotency key deduplication (`idemKey`).
func (e *Engine) EvaluateTx(ctx context.Context, agent config.AgentPolicy, req TxRequest, broadcast bool, idemKey ...string) *EvalOutcome {
	action := "eth_signTransaction"
	if broadcast {
		action = "eth_sendTransaction"
	}
	reqDigest := computeTxRequestDigest(req, broadcast)
	ik := firstOptString(idemKey)

	if ik != "" {
		cached, hit, ierr := e.store.BeginIdempotent(agent.ID, ik, reqDigest, time.Now().Unix())
		if ierr != nil {
			return e.deny(agent.ID, action, RuleIdempotencyConflict, ierr.Error(), reqDigest)
		}
		if hit {
			var prev EvalOutcome
			if json.Unmarshal(cached, &prev) == nil {
				prev.IdempotentReplay = true
				return &prev
			}
		}
	}
	finishIdem := func(out *EvalOutcome) *EvalOutcome {
		if ik != "" && out != nil {
			if out.Decision == DecisionAllow || out.Decision == DecisionEscalate {
				if enc, err := json.Marshal(out); err == nil {
					_ = e.store.CompleteIdempotent(agent.ID, ik, reqDigest, enc)
				}
			} else {
				// Release claim on deterministic denial unless broadcast was uncertain
				if out.RuleCode == RuleBroadcastUncertain {
					if enc, err := json.Marshal(out); err == nil {
						_ = e.store.CompleteIdempotent(agent.ID, ik, reqDigest, enc)
					}
				} else {
					_ = e.store.CompleteIdempotent(agent.ID, ik, reqDigest, nil)
				}
			}
		}
		return out
	}

	prep, denyOut := e.validateStages1To7Tx(ctx, agent, req, action, reqDigest, true)
	if denyOut != nil {
		return finishIdem(denyOut)
	}

	pol := e.Policy()
	needsEscalate := shouldEscalate(pol, prep.effectiveSpends)

	var apprItem *store.ApprovalItem
	if needsEscalate {
		rawReq, _ := json.Marshal(req)
		now := time.Now().Unix()
		apprItem = &store.ApprovalItem{
			Kind:          store.ApprovalKindTx,
			AgentID:       agent.ID,
			ExpiresAtUnix: now + int64(pol.Server.ApprovalTTLSec),
			RequestDigest: reqDigest,
			HumanSummary:  prep.humanSummary,
			PayloadJSON:   rawReq,
			Broadcast:     broadcast,
		}
	}

	resID, apprID, err := e.store.ReserveOrEscalate(store.ReserveInput{
		NowUnix:       time.Now().Unix(),
		Agent:         agent,
		Policy:        pol,
		Spends:        prep.effectiveSpends,
		NeedsEscalate: needsEscalate,
		Approval:      apprItem,
	})
	if err != nil {
		return finishIdem(e.denyStoreErr(agent.ID, action, reqDigest, err))
	}

	if needsEscalate {
		_, _ = e.store.AppendAudit(agent.ID, action, string(DecisionEscalate), RuleEscalatedPendingApproval,
			prep.humanSummary, reqDigest, apprID)
		e.enqueueWebhook(agent.ID, string(DecisionEscalate), RuleEscalatedPendingApproval, prep.humanSummary, apprID)
		return finishIdem(&EvalOutcome{
			Decision:     DecisionEscalate,
			RuleCode:     RuleEscalatedPendingApproval,
			Reason:       fmt.Sprintf("spend exceeds auto-approve threshold; queued for human approval (id=%s)", apprID),
			HumanSummary: prep.humanSummary,
			ApprovalID:   apprID,
			Simulation:   prep.simRes,
		})
	}

	// Auto-approved: Two-phase late nonce allocation -> sign -> optional broadcast (with uncertain-timeout Fail-Closed! HIGH-03)
	rawSigned, txHash, deterministicReject, execErr := e.signAndMaybeBroadcast(ctx, prep, broadcast)
	if execErr != nil {
		if deterministicReject {
			_ = e.store.ReleaseReservation(resID)
			return finishIdem(e.deny(agent.ID, action, RuleUpstreamError, execErr.Error(), reqDigest))
		}
		// Ambiguous network timeout / EOF: tx may already be in flight -> keep budget RESERVED & nonce floor advanced!
		return finishIdem(e.deny(agent.ID, action, RuleBroadcastUncertain,
			"ambiguous upstream broadcast timeout/EOF (budget & nonce conservatively retained): "+execErr.Error(), reqDigest))
	}

	_ = e.store.CommitReservation(resID, txHash)
	_, _ = e.store.AppendAudit(agent.ID, action, string(DecisionAllow), RuleAllowed, prep.humanSummary, reqDigest, txHash)
	return finishIdem(&EvalOutcome{
		Decision:     DecisionAllow,
		RuleCode:     RuleAllowed,
		Reason:       "approved and signed",
		HumanSummary: prep.humanSummary,
		TxHash:       txHash,
		RawSignedHex: "0x" + hex.EncodeToString(rawSigned),
		Simulation:   prep.simRes,
	})
}

func shouldEscalate(pol *config.Policy, spends map[string]*big.Int) bool {
	for assetKey, amt := range spends {
		if lim := pol.Asset(assetKey); lim != nil && amt.Cmp(lim.EscalateAbove) > 0 {
			return true
		}
	}
	return false
}

func (e *Engine) denyStoreErr(agentID, action, reqDigest string, err error) *EvalOutcome {
	code := RuleBudgetExceeded
	if errors.Is(err, store.ErrRateLimitExceeded) {
		code = RuleRateLimitExceeded
	} else if errors.Is(err, store.ErrApprovalQueueFull) {
		code = RuleApprovalQueueFull
	}
	return e.deny(agentID, action, code, err.Error(), reqDigest)
}

type preparedTx struct {
	chainID         uint64
	to              string
	value           *big.Int
	data            []byte
	gasLimit        uint64
	maxFeePerGas    *big.Int
	maxPrioPerGas   *big.Int
	explicitNonce   *uint64
	decoded         *eth.DecodedCall
	simRes          *simulator.SimulationResult
	effectiveSpends map[string]*big.Int
	humanSummary    string
}

func (e *Engine) validateStages1To7Tx(
	ctx context.Context,
	agent config.AgentPolicy,
	req TxRequest,
	action string,
	reqDigest string,
	auditDenials bool,
) (*preparedTx, *EvalOutcome) {
	fail := func(code, msg string) (*preparedTx, *EvalOutcome) {
		if auditDenials {
			return nil, e.deny(agent.ID, action, code, msg, reqDigest)
		}
		return nil, &EvalOutcome{Decision: DecisionDeny, RuleCode: code, Reason: msg}
	}

	pol := e.Policy()

	// Stage 1: Kill switch, From-match, and forbidden client Nonce (R4-06)
	if globalFrozen, agentFrozen, err := e.store.IsFrozen(agent.ID); err != nil {
		return fail(RuleUpstreamError, "kill switch read error: "+err.Error())
	} else if globalFrozen || agentFrozen {
		return fail(RuleKillSwitchActive, "emergency kill switch is active")
	}

	if strings.TrimSpace(req.From) != "" && !strings.EqualFold(strings.TrimSpace(req.From), e.signer.Address()) {
		return fail(RuleSignerMismatch, fmt.Sprintf("request 'from' %s does not match isolated signer %s", req.From, e.signer.Address()))
	}

	var explicitNonce *uint64
	if strings.TrimSpace(req.NonceHex) != "" {
		if !pol.Server.AllowClientNonce {
			return fail(RuleClientNonceForbidden, "client-supplied 'nonce' is forbidden (prevents nonce-gap griefing)")
		}
		n, err := eth.ParseHexUint64(req.NonceHex)
		if err != nil {
			return fail(RuleClientNonceForbidden, "invalid nonce hex: "+err.Error())
		}
		explicitNonce = &n
	}

	// Stage 3a: Static EIP-7702 block (Type 0x04 or non-empty authorizationList)
	if len(req.AuthorizationList) > 0 {
		return fail(Rule7702SetCodeBlocked, "EIP-7702 authorizationList is blocked by policy")
	}
	if strings.TrimSpace(req.TypeHex) != "" {
		tVal, err := eth.ParseHexUint64(req.TypeHex)
		if err != nil || tVal == uint64(eth.TxTypeSetCode) || tVal == uint64(eth.TxTypeBlob) {
			return fail(Rule7702SetCodeBlocked, fmt.Sprintf("transaction type %q is blocked", req.TypeHex))
		}
	}

	// Stage 4a: Resolve & verify ChainID across quorum RPCs
	cid := req.ChainID
	if cid == 0 {
		upCID, err := e.defaultRPC.ChainID(ctx)
		if err != nil {
			if errors.Is(err, eth.ErrRPCQuorumMismatch) {
				return fail(RuleRPCQuorumMismatch, err.Error())
			}
			return fail(RuleUpstreamError, "query upstream chainId: "+err.Error())
		}
		cid = upCID
	}
	if !pol.IsChainAllowed(cid) {
		return fail(RuleChainNotAllowed, fmt.Sprintf("chainId %d is not in allowed_chain_ids", cid))
	}

	chainRPC := e.RPCForChain(cid)

	// Stage 3b: Live on-chain EIP-7702 sender delegation check across quorum RPCs at "pending"
	if clean, del, err := e.CheckSignerEIP7702Health(ctx, cid); err != nil {
		if errors.Is(err, eth.ErrRPCQuorumMismatch) {
			return fail(RuleRPCQuorumMismatch, err.Error())
		}
		return fail(RuleUpstreamError, "check signer eth_getCode: "+err.Error())
	} else if !clean {
		e.enqueueWebhook(agent.ID, string(DecisionDeny), Rule7702SenderDelegated, "CRITICAL: signer EOA has unauthorized EIP-7702 code "+del, "")
		return fail(Rule7702SenderDelegated, fmt.Sprintf("CRITICAL: signer EOA %s has active EIP-7702 delegation to %s", e.signer.Address(), del))
	}

	// Stage 4b: Contract deployment block, blacklist, strict allowlist & selector gate
	to := strings.TrimSpace(req.To)
	if to == "" {
		return fail(RuleContractDeployBlocked, "contract deployment (empty 'to') is blocked by fail-closed policy")
	}
	if _, err := eth.ParseExactAddress20(to); err != nil {
		return fail(RuleMalformedCalldata, "invalid 'to' address: "+err.Error())
	}
	toLower := strings.ToLower(to)
	if pol.IsBlacklisted(toLower) {
		return fail(RuleBlacklistedTarget, fmt.Sprintf("target address %s is blacklisted", toLower))
	}

	rawDataHex := req.DataHex
	if rawDataHex == "" {
		rawDataHex = req.InputHex
	}
	dataBytes, err := eth.ParseHexBytes(rawDataHex)
	if err != nil {
		return fail(RuleMalformedCalldata, "invalid hex calldata: "+err.Error())
	}
	valWei, err := eth.ParseHexBig(req.ValueHex)
	if err != nil || valWei.Sign() < 0 {
		return fail(RuleMalformedCalldata, "invalid 'value'")
	}

	if pol.StrictAllowlist {
		if len(dataBytes) == 0 {
			if !pol.IsRecipientAllowed(toLower) && !pol.HasContract(toLower) {
				return fail(RuleTargetNotWhitelisted, fmt.Sprintf("recipient %s is not in allowed_recipients", toLower))
			}
		} else {
			if len(dataBytes) < 4 {
				return fail(RuleMalformedCalldata, "calldata shorter than 4-byte selector")
			}
			sel := "0x" + hex.EncodeToString(dataBytes[:4])
			if _, ok := pol.IsContractCallAllowed(toLower, sel); !ok {
				return fail(RuleSelectorNotAllowed, fmt.Sprintf("call %s on contract %s is not whitelisted", sel, toLower))
			}
		}
	}

	// Stage 5: Strict canonical-length ABI decode, approval caps, NFT approval, Permit/Permit2, WETH wrap guard
	decoded, derr := eth.DecodeCalldata(toLower, valWei, dataBytes)
	if derr != nil {
		return fail(RuleMalformedCalldata, derr.Error())
	}
	declaredOutflows := make(map[string]*big.Int)
	if valWei.Sign() > 0 {
		declaredOutflows[config.NativeAssetKey] = new(big.Int).Set(valWei)
	}

	switch decoded.Kind {
	case eth.CallKindOnchainPermit:
		return fail(RuleOnchainPermitBlocked, "on-chain Permit / Permit2 calls are blocked")

	case eth.CallKindERC721SetApproval:
		if decoded.ApprovedBool {
			return fail(RuleSetApprovalForAll, fmt.Sprintf("ERC721/1155 setApprovalForAll(true) to %s is blocked", decoded.SpenderOrTo))
		}

	case eth.CallKindWETHDeposit, eth.CallKindWETHWithdraw:
		assetCfg := pol.Asset(toLower)
		if assetCfg == nil || !assetCfg.IsWrappedNative {
			return fail(RuleWrappedNativeBlocked, fmt.Sprintf("wrapped-native deposit/withdraw on %s is not configured with is_wrapped_native=true", toLower))
		}

	case eth.CallKindERC20Approve:
		if pol.IsBlacklisted(decoded.SpenderOrTo) {
			return fail(RuleBlacklistedTarget, fmt.Sprintf("approval spender %s is blacklisted", decoded.SpenderOrTo))
		}
		if pol.StrictAllowlist && !pol.IsRecipientAllowed(decoded.SpenderOrTo) && !pol.HasContract(decoded.SpenderOrTo) {
			return fail(RuleTargetNotWhitelisted, fmt.Sprintf("approval spender %s is not whitelisted", decoded.SpenderOrTo))
		}
		assetCfg := pol.Asset(toLower)
		if assetCfg == nil {
			return fail(RuleNFTApprovalBlocked, fmt.Sprintf("approve() on unconfigured token/NFT contract %s is blocked", toLower))
		}
		if decoded.Amount != nil && decoded.Amount.Sign() > 0 {
			if decoded.IsUnlimited || decoded.Amount.Cmp(assetCfg.MaxApproval) > 0 {
				return fail(RuleUnlimitedApproval, fmt.Sprintf("approval %s on %s exceeds max_approval %s",
					decoded.Amount.String(), assetCfg.Symbol, assetCfg.MaxApproval.String()))
			}
			declaredOutflows[toLower] = new(big.Int).Set(decoded.Amount)
		}

	case eth.CallKindERC20Transfer, eth.CallKindERC20TransferFrom:
		if pol.IsBlacklisted(decoded.SpenderOrTo) {
			return fail(RuleBlacklistedTarget, fmt.Sprintf("token recipient %s is blacklisted", decoded.SpenderOrTo))
		}
		if pol.StrictAllowlist && !pol.IsRecipientAllowed(decoded.SpenderOrTo) && !pol.HasContract(decoded.SpenderOrTo) {
			return fail(RuleTargetNotWhitelisted, fmt.Sprintf("token recipient %s is not in allowed_recipients", decoded.SpenderOrTo))
		}
		assetCfg := pol.Asset(toLower)
		if assetCfg == nil {
			return fail("RULE_UNCONFIGURED_ASSET_OUTFLOW", fmt.Sprintf("transfer on unconfigured token %s is blocked", toLower))
		}
		if decoded.Kind == eth.CallKindERC20Transfer || strings.EqualFold(decoded.From, e.signer.Address()) {
			if decoded.Amount != nil && decoded.Amount.Sign() > 0 {
				declaredOutflows[toLower] = new(big.Int).Set(decoded.Amount)
			}
		}
	}

	// Stage 4c: Resolve Gas & enforce Gas Griefing ceilings
	gasLimit, maxFee, maxPrio, gerr := e.resolveAndValidateGas(ctx, chainRPC, pol, req, toLower, valWei, dataBytes)
	if gerr != nil {
		return fail(RuleGasCapExceeded, gerr.Error())
	}

	// Stage 7: Multi-RPC quorum `"pending"` simulation (`eth_call` + `debug_traceCall(callTracer, withLog=true)`)
	callMsg := eth.CallMsg{
		From:                 e.signer.Address(),
		To:                   toLower,
		Gas:                  eth.FormatHexUint64(gasLimit),
		MaxFeePerGas:         eth.FormatHexBig(maxFee),
		MaxPriorityFeePerGas: eth.FormatHexBig(maxPrio),
		Value:                eth.FormatHexBig(valWei),
		Data:                 "0x" + hex.EncodeToString(dataBytes),
	}
	simRes, serr := e.simForChain(cid).Simulate(ctx, pol, e.signer.Address(), callMsg)
	if serr != nil {
		if errors.Is(serr, eth.ErrRPCQuorumMismatch) {
			return fail(RuleRPCQuorumMismatch, serr.Error())
		}
		return fail(RuleUpstreamError, serr.Error())
	}
	if v := simRes.FirstViolation(); v != nil {
		return fail(string(v.Code), v.Message)
	}

	effective := make(map[string]*big.Int)
	for k, v := range declaredOutflows {
		effective[k] = new(big.Int).Set(v)
	}
	for k, simAmt := range simRes.AssetOutflows {
		if cur, ok := effective[k]; !ok || simAmt.Cmp(cur) > 0 {
			effective[k] = new(big.Int).Set(simAmt)
		}
	}
	worstGasWei := new(big.Int).Mul(new(big.Int).SetUint64(gasLimit), maxFee)
	if cur, ok := effective[config.NativeAssetKey]; ok {
		cur.Add(cur, worstGasWei)
	} else if worstGasWei.Sign() > 0 {
		effective[config.NativeAssetKey] = worstGasWei
	}

	summary := buildHumanSummary(pol, decoded, effective)
	return &preparedTx{
		chainID:         cid,
		to:              toLower,
		value:           valWei,
		data:            dataBytes,
		gasLimit:        gasLimit,
		maxFeePerGas:    maxFee,
		maxPrioPerGas:   maxPrio,
		explicitNonce:   explicitNonce,
		decoded:         decoded,
		simRes:          simRes,
		effectiveSpends: effective,
		humanSummary:    summary,
	}, nil
}

func (e *Engine) resolveAndValidateGas(
	ctx context.Context,
	chainRPC *eth.RPCClient,
	pol *config.Policy,
	req TxRequest,
	toLower string,
	valWei *big.Int,
	dataBytes []byte,
) (gasLimit uint64, maxFee *big.Int, maxPrio *big.Int, err error) {
	maxFeeCapWei := new(big.Int).Mul(new(big.Int).SetUint64(pol.Gas.MaxFeePerGasGwei), big.NewInt(1_000_000_000))
	maxPrioCapWei := new(big.Int).Mul(new(big.Int).SetUint64(pol.Gas.MaxPriorityFeePerGasGw), big.NewInt(1_000_000_000))

	if strings.TrimSpace(req.MaxPriorityFeeHex) != "" {
		maxPrio, err = eth.ParseHexBig(req.MaxPriorityFeeHex)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("invalid maxPriorityFeePerGas: %w", err)
		}
	} else if strings.TrimSpace(req.GasPriceHex) != "" {
		maxPrio, err = eth.ParseHexBig(req.GasPriceHex)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("invalid gasPrice: %w", err)
		}
	} else {
		tip, terr := chainRPC.MaxPriorityFeePerGas(ctx)
		if terr != nil || tip.Sign() <= 0 {
			tip = big.NewInt(1_000_000_000)
		}
		if tip.Cmp(maxPrioCapWei) > 0 {
			tip = new(big.Int).Set(maxPrioCapWei)
		}
		maxPrio = tip
	}

	if strings.TrimSpace(req.MaxFeePerGasHex) != "" {
		maxFee, err = eth.ParseHexBig(req.MaxFeePerGasHex)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("invalid maxFeePerGas: %w", err)
		}
	} else if strings.TrimSpace(req.GasPriceHex) != "" {
		maxFee, err = eth.ParseHexBig(req.GasPriceHex)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("invalid gasPrice: %w", err)
		}
	} else {
		gp, gerr := chainRPC.GasPrice(ctx)
		if gerr != nil || gp.Sign() <= 0 {
			gp = big.NewInt(2_000_000_000)
		}
		maxFee = new(big.Int).Add(gp, maxPrio)
		if maxFee.Cmp(maxFeeCapWei) > 0 {
			maxFee = new(big.Int).Set(maxFeeCapWei)
		}
	}

	if maxPrio.Cmp(maxPrioCapWei) > 0 {
		return 0, nil, nil, fmt.Errorf("maxPriorityFeePerGas %s wei exceeds cap %d gwei", maxPrio.String(), pol.Gas.MaxPriorityFeePerGasGw)
	}
	if maxFee.Cmp(maxFeeCapWei) > 0 {
		return 0, nil, nil, fmt.Errorf("maxFeePerGas %s wei exceeds cap %d gwei", maxFee.String(), pol.Gas.MaxFeePerGasGwei)
	}
	if maxFee.Cmp(maxPrio) < 0 {
		maxFee = new(big.Int).Set(maxPrio)
	}

	if strings.TrimSpace(req.GasHex) != "" {
		gasLimit, err = eth.ParseHexUint64(req.GasHex)
		if err != nil || gasLimit == 0 {
			return 0, nil, nil, fmt.Errorf("invalid gas limit %q", req.GasHex)
		}
	} else {
		est, eerr := chainRPC.EstimateGas(ctx, eth.CallMsg{
			From:  e.signer.Address(),
			To:    toLower,
			Value: eth.FormatHexBig(valWei),
			Data:  "0x" + hex.EncodeToString(dataBytes),
		}, "pending")
		if eerr != nil {
			return 0, nil, nil, fmt.Errorf("estimateGas reverted/failed: %w", eerr)
		}
		gasLimit = est + (est / 5)
		if gasLimit < 21_000 {
			gasLimit = 21_000
		}
		if gasLimit > pol.Gas.MaxGasLimit && est <= pol.Gas.MaxGasLimit {
			gasLimit = pol.Gas.MaxGasLimit
		}
	}

	if gasLimit > pol.Gas.MaxGasLimit {
		return 0, nil, nil, fmt.Errorf("gas limit %d exceeds policy max_gas_limit %d", gasLimit, pol.Gas.MaxGasLimit)
	}
	return gasLimit, maxFee, maxPrio, nil
}

// signAndMaybeBroadcast returns `(rawSigned, txHash, isDeterministicReject, err)`.
// If `err != nil && !isDeterministicReject`, the broadcast experienced an ambiguous transport timeout/EOF so the
// caller MUST NOT rollback budget reservation or reuse the nonce (HIGH-03 Fail-Closed).
func (e *Engine) signAndMaybeBroadcast(ctx context.Context, prep *preparedTx, broadcast bool) ([]byte, string, bool, error) {
	chainRPC := e.RPCForChain(prep.chainID)
	var (
		nonce        uint64
		allocatedOwn bool
		err          error
	)
	if prep.explicitNonce != nil {
		nonce = *prep.explicitNonce
	} else {
		nonceCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		nonce, err = e.signer.AcquireNonce(nonceCtx, prep.chainID, chainRPC)
		cancel()
		if err != nil {
			return nil, "", true, err
		}
		allocatedOwn = true
	}

	dynTx := &eth.DynamicFeeTx{
		ChainID:              prep.chainID,
		Nonce:                nonce,
		MaxPriorityFeePerGas: prep.maxPrioPerGas,
		MaxFeePerGas:         prep.maxFeePerGas,
		GasLimit:             prep.gasLimit,
		To:                   prep.to,
		Value:                prep.value,
		Data:                 prep.data,
	}
	rawSigned, txHash, err := e.signer.SignDynamicFeeTx(dynTx)
	if err != nil {
		if allocatedOwn {
			e.signer.RollbackNonce(prep.chainID, nonce)
		}
		return nil, "", true, err
	}

	if !broadcast {
		_ = e.store.RecordNonceFloor(prep.chainID, e.signer.Address(), nonce+1)
		return rawSigned, txHash, false, nil
	}

	sentHash, berr := chainRPC.SendRawTransaction(ctx, rawSigned)
	if berr != nil {
		if allocatedOwn && strings.Contains(strings.ToLower(berr.Error()), "nonce too low") {
			if _, serr := e.signer.ResyncNonce(ctx, prep.chainID, chainRPC); serr == nil {
				if retryNonce, aerr := e.signer.AcquireNonce(ctx, prep.chainID, chainRPC); aerr == nil {
					dynTx.Nonce = retryNonce
					if raw2, _, s2err := e.signer.SignDynamicFeeTx(dynTx); s2err == nil {
						sh2, b2err := chainRPC.SendRawTransaction(ctx, raw2)
						if b2err == nil {
							_ = e.store.RecordNonceFloor(prep.chainID, e.signer.Address(), retryNonce+1)
							return raw2, sh2, false, nil
						}
						if !eth.IsDeterministicRPCRejection(b2err) {
							_ = e.store.RecordNonceFloor(prep.chainID, e.signer.Address(), retryNonce+1)
							return nil, "", false, b2err
						}
					}
					e.signer.RollbackNonce(prep.chainID, retryNonce)
				}
			}
			return nil, "", true, berr
		}

		if eth.IsDeterministicRPCRejection(berr) {
			if allocatedOwn {
				e.signer.RollbackNonce(prep.chainID, nonce)
			}
			return nil, "", true, berr
		}

		// Ambiguous network timeout / EOF: persist nonce floor & refuse to rollback! (HIGH-03)
		_ = e.store.RecordNonceFloor(prep.chainID, e.signer.Address(), nonce+1)
		return nil, "", false, berr
	}

	_ = e.store.RecordNonceFloor(prep.chainID, e.signer.Address(), nonce+1)
	if sentHash != "" {
		txHash = sentHash
	}
	return rawSigned, txHash, false, nil
}

// EvaluateRawTx handles eth_sendRawTransaction in secondary hot-wallet guard mode (CRIT-01: now enforces
// escalation thresholds, anti-TOCTOU approval queue, idempotency deduplication, and local nonce floor sync!).
func (e *Engine) EvaluateRawTx(ctx context.Context, agent config.AgentPolicy, rawHex string, idemKey ...string) *EvalOutcome {
	const action = "eth_sendRawTransaction"
	pol := e.Policy()
	if !pol.Server.AllowRawTxRelay {
		return e.deny(agent.ID, action, RuleRawTxRelayDisabled,
			"eth_sendRawTransaction is disabled in isolated-signer mode (allow_raw_tx_relay=false)", "")
	}
	rawBytes, err := eth.ParseHexBytes(rawHex)
	if err != nil || len(rawBytes) == 0 {
		return e.deny(agent.ID, action, RuleMalformedCalldata, "invalid raw tx hex", "")
	}
	parsed, err := eth.ParseSignedRawTx(rawBytes)
	if err != nil {
		return e.deny(agent.ID, action, RuleMalformedCalldata, "decode signed raw tx: "+err.Error(), "")
	}
	if parsed.Type == eth.TxTypeSetCode || len(parsed.Authorizations) > 0 {
		return e.deny(agent.ID, action, Rule7702SetCodeBlocked, "EIP-7702 Type 0x04 raw transaction blocked", parsed.TxHash)
	}

	ik := firstOptString(idemKey)
	if ik != "" {
		cached, hit, ierr := e.store.BeginIdempotent(agent.ID, ik, parsed.TxHash, time.Now().Unix())
		if ierr != nil {
			return e.deny(agent.ID, action, RuleIdempotencyConflict, ierr.Error(), parsed.TxHash)
		}
		if hit {
			var prev EvalOutcome
			if json.Unmarshal(cached, &prev) == nil {
				prev.IdempotentReplay = true
				return &prev
			}
		}
	}
	finishIdem := func(out *EvalOutcome) *EvalOutcome {
		if ik != "" && out != nil {
			if out.Decision == DecisionAllow || out.Decision == DecisionEscalate || out.RuleCode == RuleBroadcastUncertain {
				if enc, err := json.Marshal(out); err == nil {
					_ = e.store.CompleteIdempotent(agent.ID, ik, parsed.TxHash, enc)
				}
			} else {
				_ = e.store.CompleteIdempotent(agent.ID, ik, parsed.TxHash, nil)
			}
		}
		return out
	}

	synthReq := TxRequest{
		ChainID:           parsed.ChainID,
		From:              parsed.From,
		To:                parsed.To,
		ValueHex:          eth.FormatHexBig(parsed.Value),
		DataHex:           "0x" + hex.EncodeToString(parsed.Data),
		GasHex:            eth.FormatHexUint64(parsed.GasLimit),
		MaxFeePerGasHex:   eth.FormatHexBig(parsed.MaxFeePerGas),
		MaxPriorityFeeHex: eth.FormatHexBig(parsed.MaxPriorityFeePerGas),
	}
	prep, denyOut := e.validateStages1To7Tx(ctx, agent, synthReq, action, parsed.TxHash, true)
	if denyOut != nil {
		return finishIdem(denyOut)
	}

	// Enforce escalation threshold identically to EvaluateTx! (CRIT-01 fix)
	needsEscalate := shouldEscalate(pol, prep.effectiveSpends)
	var apprItem *store.ApprovalItem
	if needsEscalate {
		rawPayload, _ := json.Marshal(map[string]string{"rawHex": "0x" + hex.EncodeToString(rawBytes)})
		apprItem = &store.ApprovalItem{
			Kind:          store.ApprovalKindRawTx,
			AgentID:       agent.ID,
			ExpiresAtUnix: time.Now().Unix() + int64(pol.Server.ApprovalTTLSec),
			RequestDigest: parsed.TxHash,
			HumanSummary:  prep.humanSummary,
			PayloadJSON:   rawPayload,
			Broadcast:     true,
		}
	}

	resID, apprID, berr := e.store.ReserveOrEscalate(store.ReserveInput{
		NowUnix:       time.Now().Unix(),
		Agent:         agent,
		Policy:        pol,
		Spends:        prep.effectiveSpends,
		NeedsEscalate: needsEscalate,
		Approval:      apprItem,
	})
	if berr != nil {
		return finishIdem(e.denyStoreErr(agent.ID, action, parsed.TxHash, berr))
	}

	if needsEscalate {
		_, _ = e.store.AppendAudit(agent.ID, action, string(DecisionEscalate), RuleEscalatedPendingApproval, prep.humanSummary, parsed.TxHash, apprID)
		e.enqueueWebhook(agent.ID, string(DecisionEscalate), RuleEscalatedPendingApproval, prep.humanSummary, apprID)
		return finishIdem(&EvalOutcome{
			Decision:     DecisionEscalate,
			RuleCode:     RuleEscalatedPendingApproval,
			Reason:       fmt.Sprintf("raw tx spend exceeds auto-approve threshold; queued for human approval (id=%s)", apprID),
			HumanSummary: prep.humanSummary,
			ApprovalID:   apprID,
			Simulation:   prep.simRes,
		})
	}

	chainRPC := e.RPCForChain(parsed.ChainID)
	txHash, serr := chainRPC.SendRawTransaction(ctx, rawBytes)
	if serr != nil {
		if eth.IsDeterministicRPCRejection(serr) {
			_ = e.store.ReleaseReservation(resID)
			return finishIdem(e.deny(agent.ID, action, RuleUpstreamError, serr.Error(), parsed.TxHash))
		}
		e.signer.SyncNonceFloor(parsed.ChainID, parsed.Nonce+1)
		_ = e.store.RecordNonceFloor(parsed.ChainID, parsed.From, parsed.Nonce+1)
		return finishIdem(e.deny(agent.ID, action, RuleBroadcastUncertain,
			"ambiguous broadcast timeout/EOF (budget & nonce conservatively retained): "+serr.Error(), parsed.TxHash))
	}

	// Sync local nonce floor so subsequent firewall-signed transactions never collide with relayed raw tx! (CRIT-01 fix)
	e.signer.SyncNonceFloor(parsed.ChainID, parsed.Nonce+1)
	_ = e.store.RecordNonceFloor(parsed.ChainID, parsed.From, parsed.Nonce+1)

	_ = e.store.CommitReservation(resID, txHash)
	_, _ = e.store.AppendAudit(agent.ID, action, string(DecisionAllow), RuleAllowed, prep.humanSummary, parsed.TxHash, txHash)
	return finishIdem(&EvalOutcome{
		Decision:     DecisionAllow,
		RuleCode:     RuleAllowed,
		Reason:       "raw transaction verified and relayed",
		HumanSummary: prep.humanSummary,
		TxHash:       txHash,
	})
}

type preparedTypedData struct {
	td                *eth.TypedData
	chainID           uint64
	verifyingContract string
	assetLim          *config.ParsedAssetLimits
	claims            *eth.EIP3009AuthClaims
	summary           string
}

// validateStages1To6TypedData unifies initial EIP-712/EIP-3009 evaluation and full anti-TOCTOU re-verification during human approval (CRIT-02).
func (e *Engine) validateStages1To6TypedData(
	ctx context.Context,
	agent config.AgentPolicy,
	signerParam string,
	rawTypedJSON []byte,
	reqDigest string,
	enforceMaxTTLWindow bool,
	auditDenials bool,
) (*preparedTypedData, *EvalOutcome) {
	const action = "eth_signTypedData_v4"
	fail := func(code, msg string) (*preparedTypedData, *EvalOutcome) {
		if auditDenials {
			return nil, e.deny(agent.ID, action, code, msg, reqDigest)
		}
		return nil, &EvalOutcome{Decision: DecisionDeny, RuleCode: code, Reason: msg}
	}

	if gFrozen, aFrozen, err := e.store.IsFrozen(agent.ID); err != nil {
		return fail(RuleUpstreamError, "kill switch check failed: "+err.Error())
	} else if gFrozen || aFrozen {
		return fail(RuleKillSwitchActive, "emergency kill switch is active")
	}
	if strings.TrimSpace(signerParam) != "" && !strings.EqualFold(strings.TrimSpace(signerParam), e.signer.Address()) {
		return fail(RuleSignerMismatch, "requested signer address does not match isolated signer")
	}

	pol := e.Policy()
	td, err := eth.ParseTypedData(rawTypedJSON)
	if err != nil {
		return fail(RuleEIP712Blocked, err.Error())
	}
	cid, verifyingContract, err := td.DomainChainIDAndContract()
	if err != nil {
		return fail(RuleEIP712Blocked, err.Error())
	}
	if !pol.IsChainAllowed(cid) {
		return fail(RuleChainNotAllowed, fmt.Sprintf("EIP-712 domain.chainId %d not allowed", cid))
	}

	if clean, del, err := e.CheckSignerEIP7702Health(ctx, cid); err != nil {
		if errors.Is(err, eth.ErrRPCQuorumMismatch) {
			return fail(RuleRPCQuorumMismatch, err.Error())
		}
		return fail(RuleUpstreamError, "eth_getCode failed: "+err.Error())
	} else if !clean {
		return fail(Rule7702SenderDelegated, "CRITICAL: signer EOA is EIP-7702 delegated to "+del)
	}

	if pol.IsBlacklisted(verifyingContract) {
		return fail(RuleBlacklistedTarget, "EIP-712 verifyingContract is blacklisted")
	}
	if !pol.EIP712.AllowEIP3009 || (td.PrimaryType != "TransferWithAuthorization" && td.PrimaryType != "ReceiveWithAuthorization") {
		return fail(RuleEIP712Blocked,
			fmt.Sprintf("EIP-712 primaryType %q is blocked (Permit/Permit2/arbitrary typed-data forbidden)", td.PrimaryType))
	}
	if !pol.IsTrustedEIP3009Token(verifyingContract) {
		return fail(RuleEIP712Blocked, fmt.Sprintf("verifyingContract %s is not in eip712.trusted_tokens", verifyingContract))
	}
	assetLim := pol.Asset(verifyingContract)
	if assetLim == nil {
		return fail("RULE_UNCONFIGURED_ASSET_OUTFLOW", fmt.Sprintf("EIP-3009 token %s has no asset budget configured", verifyingContract))
	}

	claims, err := td.ValidateCanonicalEIP3009()
	if err != nil {
		return fail(RuleEIP3009SchemaInvalid, err.Error())
	}
	if !strings.EqualFold(claims.From, e.signer.Address()) {
		return fail(RuleSignerMismatch, "EIP-3009 message.from does not match isolated signer")
	}
	if pol.IsBlacklisted(claims.To) {
		return fail(RuleBlacklistedTarget, fmt.Sprintf("EIP-3009 recipient %s is blacklisted", claims.To))
	}
	if pol.StrictAllowlist && !pol.IsRecipientAllowed(claims.To) && !pol.HasContract(claims.To) {
		return fail(RuleTargetNotWhitelisted, fmt.Sprintf("EIP-3009 recipient %s is not whitelisted", claims.To))
	}

	// Verify EIP-3009 recipient EOA has not been hijacked into an unauthorized EIP-7702 proxy!
	if recCode, cerr := e.RPCForChain(cid).GetCode(ctx, claims.To, "pending"); cerr != nil {
		if errors.Is(cerr, eth.ErrRPCQuorumMismatch) {
			return fail(RuleRPCQuorumMismatch, cerr.Error())
		}
		return fail(RuleUpstreamError, "recipient eth_getCode failed: "+cerr.Error())
	} else if del, isDel := eth.ExtractEIP7702Delegate(recCode); isDel && !pol.Is7702DelegateAllowed(del) {
		return fail(RuleTarget7702Delegated, fmt.Sprintf("EIP-3009 recipient %s has unauthorized EIP-7702 delegation -> %s", claims.To, del))
	}

	now := uint64(time.Now().Unix())
	if claims.ValidBefore <= now || claims.ValidBefore <= claims.ValidAfter {
		return fail(RuleEIP3009SchemaInvalid, "EIP-3009 validBefore is already expired or <= validAfter")
	}
	if enforceMaxTTLWindow && claims.ValidBefore-now > pol.EIP712.MaxEIP3009TTLSeconds {
		return fail(RuleEIP3009SchemaInvalid,
			fmt.Sprintf("EIP-3009 validity window (%ds) exceeds max_eip3009_ttl_sec (%ds)",
				claims.ValidBefore-now, pol.EIP712.MaxEIP3009TTLSeconds))
	}
	if err := e.store.CheckEIP3009NonceUnused(cid, verifyingContract, claims.NonceHex); err != nil {
		return fail(RuleEIP3009Replay, err.Error())
	}

	summary := fmt.Sprintf("EIP-3009 %s %s -> %s",
		td.PrimaryType, eth.FormatTokenUnits(claims.Value, assetLim.Decimals, assetLim.Symbol), claims.To)
	return &preparedTypedData{
		td:                td,
		chainID:           cid,
		verifyingContract: verifyingContract,
		assetLim:          assetLim,
		claims:            claims,
		summary:           summary,
	}, nil
}

// EvaluateTypedData enforces Stage 6 EIP-712 / EIP-3009 firewall rules with optional idempotency key deduplication.
func (e *Engine) EvaluateTypedData(ctx context.Context, agent config.AgentPolicy, signerParam string, rawTypedJSON []byte, idemKey ...string) *EvalOutcome {
	const action = "eth_signTypedData_v4"
	reqDigest := sha256Hex(rawTypedJSON)
	ik := firstOptString(idemKey)

	if ik != "" {
		cached, hit, ierr := e.store.BeginIdempotent(agent.ID, ik, reqDigest, time.Now().Unix())
		if ierr != nil {
			return e.deny(agent.ID, action, RuleIdempotencyConflict, ierr.Error(), reqDigest)
		}
		if hit {
			var prev EvalOutcome
			if json.Unmarshal(cached, &prev) == nil {
				prev.IdempotentReplay = true
				return &prev
			}
		}
	}
	finishIdem := func(out *EvalOutcome) *EvalOutcome {
		if ik != "" && out != nil {
			if out.Decision == DecisionAllow || out.Decision == DecisionEscalate {
				if enc, err := json.Marshal(out); err == nil {
					_ = e.store.CompleteIdempotent(agent.ID, ik, reqDigest, enc)
				}
			} else {
				_ = e.store.CompleteIdempotent(agent.ID, ik, reqDigest, nil)
			}
		}
		return out
	}

	prep, denyOut := e.validateStages1To6TypedData(ctx, agent, signerParam, rawTypedJSON, reqDigest, true, true)
	if denyOut != nil {
		return finishIdem(denyOut)
	}

	pol := e.Policy()
	now := time.Now().Unix()
	spends := map[string]*big.Int{
		strings.ToLower(prep.verifyingContract): new(big.Int).Set(prep.claims.Value),
	}
	needsEscalate := prep.claims.Value.Cmp(prep.assetLim.EscalateAbove) > 0

	var apprItem *store.ApprovalItem
	if needsEscalate {
		apprItem = &store.ApprovalItem{
			Kind:          store.ApprovalKindTypedData,
			AgentID:       agent.ID,
			ExpiresAtUnix: now + int64(pol.Server.ApprovalTTLSec),
			RequestDigest: reqDigest,
			HumanSummary:  prep.summary,
			PayloadJSON:   bytes.Clone(rawTypedJSON),
		}
	}

	resID, apprID, berr := e.store.ReserveOrEscalate(store.ReserveInput{
		NowUnix:       now,
		Agent:         agent,
		Policy:        pol,
		Spends:        spends,
		NeedsEscalate: needsEscalate,
		Approval:      apprItem,
	})
	if berr != nil {
		return finishIdem(e.denyStoreErr(agent.ID, action, reqDigest, berr))
	}

	if needsEscalate {
		_, _ = e.store.AppendAudit(agent.ID, action, string(DecisionEscalate), RuleEscalatedPendingApproval, prep.summary, reqDigest, apprID)
		e.enqueueWebhook(agent.ID, string(DecisionEscalate), RuleEscalatedPendingApproval, prep.summary, apprID)
		return finishIdem(&EvalOutcome{
			Decision:     DecisionEscalate,
			RuleCode:     RuleEscalatedPendingApproval,
			Reason:       fmt.Sprintf("EIP-3009 amount exceeds auto-approve threshold; queued (id=%s)", apprID),
			HumanSummary: prep.summary,
			ApprovalID:   apprID,
		})
	}

	sigHex, _, _, _, _, serr := e.signer.SignTypedData(prep.td)
	if serr != nil {
		_ = e.store.ReleaseReservation(resID)
		return finishIdem(e.deny(agent.ID, action, RuleUpstreamError, serr.Error(), reqDigest))
	}
	if err := e.store.MarkEIP3009NonceUsed(prep.chainID, prep.verifyingContract, prep.claims.NonceHex, agent.ID); err != nil {
		_ = e.store.ReleaseReservation(resID)
		return finishIdem(e.deny(agent.ID, action, RuleEIP3009Replay, err.Error(), reqDigest))
	}

	_ = e.store.CommitReservation(resID, sigHex[:18])
	_, _ = e.store.AppendAudit(agent.ID, action, string(DecisionAllow), RuleAllowed, prep.summary, reqDigest, sigHex[:18])
	return finishIdem(&EvalOutcome{
		Decision:     DecisionAllow,
		RuleCode:     RuleAllowed,
		Reason:       "EIP-3009 authorization signed",
		HumanSummary: prep.summary,
		SignatureHex: sigHex,
	})
}

// ApprovePending executes full anti-TOCTOU re-verification across all approval types (Tx, RawTx, TypedData) (CRIT-01, CRIT-02).
func (e *Engine) ApprovePending(ctx context.Context, approvalID string) (*store.ApprovalItem, *EvalOutcome, error) {
	now := time.Now().Unix()
	item, err := e.store.GetApproval(approvalID, now)
	if err != nil {
		return nil, nil, err
	}
	if item.Status == store.ApprovalExpired {
		return item, nil, store.ErrApprovalExpired
	}
	if item.Status != store.ApprovalPending {
		return item, nil, store.ErrApprovalNotPending
	}

	pol := e.Policy()
	agent, ok := pol.AgentByID(item.AgentID)
	if !ok {
		_, _, _ = e.store.FinalizeApprovalRejected(approvalID, "agent removed from policy", now)
		return nil, nil, fmt.Errorf("agent %q no longer exists in policy", item.AgentID)
	}

	switch item.Kind {
	case store.ApprovalKindTx:
		var req TxRequest
		if err := json.Unmarshal(item.PayloadJSON, &req); err != nil {
			_, _, _ = e.store.FinalizeApprovalRejected(approvalID, "corrupt payload", now)
			return nil, nil, err
		}
		if computeTxRequestDigest(req, item.Broadcast) != item.RequestDigest {
			_, _, _ = e.store.FinalizeApprovalRejected(approvalID, "requestDigest tamper mismatch", now)
			return nil, nil, fmt.Errorf("TOCTOU abort: requestDigest mismatch")
		}

		prep, denyOut := e.validateStages1To7Tx(ctx, agent, req, "approval_approve_tx", item.RequestDigest, false)
		if denyOut != nil {
			if denyOut.RuleCode == RuleKillSwitchActive {
				return item, denyOut, fmt.Errorf("cannot approve while kill switch is active (%s)", denyOut.Reason)
			}
			_, _, _ = e.store.FinalizeApprovalRejected(approvalID, "TOCTOU re-check failed: "+denyOut.Reason, now)
			return nil, denyOut, fmt.Errorf("TOCTOU re-verification denied (%s): %s", denyOut.RuleCode, denyOut.Reason)
		}

		for assetKey, liveAmt := range prep.effectiveSpends {
			origStr := item.AssetAmounts[strings.ToLower(assetKey)]
			origAmt, _ := new(big.Int).SetString(origStr, 10)
			if origAmt == nil {
				origAmt = big.NewInt(0)
			}
			if liveAmt.Cmp(origAmt) > 0 {
				reason := fmt.Sprintf("TOCTOU outflow drift on %s: live %s > reserved %s", assetKey, liveAmt.String(), origAmt.String())
				_, _, _ = e.store.FinalizeApprovalRejected(approvalID, reason, now)
				return nil, nil, errors.New(reason)
			}
		}

		rawSigned, txHash, _, execErr := e.signAndMaybeBroadcast(ctx, prep, item.Broadcast)
		if execErr != nil {
			return item, nil, fmt.Errorf("broadcast failed during approval: %w", execErr)
		}

		resRef := txHash
		if !item.Broadcast {
			resRef = "0x" + hex.EncodeToString(rawSigned)
		}
		updated, _, ferr := e.store.FinalizeApprovalApproved(approvalID, resRef, time.Now().Unix(), nil)
		if ferr != nil {
			return nil, nil, ferr
		}
		return updated, &EvalOutcome{
			Decision:     DecisionAllow,
			RuleCode:     "HUMAN_APPROVED",
			Reason:       "human approved and executed",
			HumanSummary: prep.humanSummary,
			TxHash:       txHash,
			RawSignedHex: "0x" + hex.EncodeToString(rawSigned),
			Simulation:   prep.simRes,
		}, nil

	case store.ApprovalKindRawTx:
		var payload struct {
			RawHex string `json:"rawHex"`
		}
		if err := json.Unmarshal(item.PayloadJSON, &payload); err != nil {
			_, _, _ = e.store.FinalizeApprovalRejected(approvalID, "corrupt raw tx payload", now)
			return nil, nil, err
		}
		rawBytes, err := eth.ParseHexBytes(payload.RawHex)
		if err != nil {
			return nil, nil, err
		}
		parsed, err := eth.ParseSignedRawTx(rawBytes)
		if err != nil || parsed.TxHash != item.RequestDigest {
			_, _, _ = e.store.FinalizeApprovalRejected(approvalID, "raw tx digest mismatch", now)
			return nil, nil, fmt.Errorf("TOCTOU abort: raw tx hash mismatch")
		}
		synthReq := TxRequest{
			ChainID:           parsed.ChainID,
			From:              parsed.From,
			To:                parsed.To,
			ValueHex:          eth.FormatHexBig(parsed.Value),
			DataHex:           "0x" + hex.EncodeToString(parsed.Data),
			GasHex:            eth.FormatHexUint64(parsed.GasLimit),
			MaxFeePerGasHex:   eth.FormatHexBig(parsed.MaxFeePerGas),
			MaxPriorityFeeHex: eth.FormatHexBig(parsed.MaxPriorityFeePerGas),
		}
		prep, denyOut := e.validateStages1To7Tx(ctx, agent, synthReq, "approval_approve_rawtx", item.RequestDigest, false)
		if denyOut != nil {
			if denyOut.RuleCode == RuleKillSwitchActive {
				return item, denyOut, fmt.Errorf("cannot approve while kill switch is active")
			}
			_, _, _ = e.store.FinalizeApprovalRejected(approvalID, "TOCTOU re-check failed: "+denyOut.Reason, now)
			return nil, denyOut, fmt.Errorf("TOCTOU re-verification denied (%s): %s", denyOut.RuleCode, denyOut.Reason)
		}
		txHash, serr := e.RPCForChain(parsed.ChainID).SendRawTransaction(ctx, rawBytes)
		if serr != nil {
			return item, nil, fmt.Errorf("raw tx broadcast failed: %w", serr)
		}
		e.signer.SyncNonceFloor(parsed.ChainID, parsed.Nonce+1)
		_ = e.store.RecordNonceFloor(parsed.ChainID, parsed.From, parsed.Nonce+1)
		updated, _, ferr := e.store.FinalizeApprovalApproved(approvalID, txHash, time.Now().Unix(), nil)
		if ferr != nil {
			return nil, nil, ferr
		}
		return updated, &EvalOutcome{
			Decision:     DecisionAllow,
			RuleCode:     "HUMAN_APPROVED",
			Reason:       "human approved and relayed raw transaction",
			HumanSummary: prep.humanSummary,
			TxHash:       txHash,
			Simulation:   prep.simRes,
		}, nil

	case store.ApprovalKindTypedData:
		if sha256Hex(item.PayloadJSON) != item.RequestDigest {
			_, _, _ = e.store.FinalizeApprovalRejected(approvalID, "requestDigest mismatch", now)
			return nil, nil, fmt.Errorf("TOCTOU abort: typed-data digest mismatch")
		}
		// Re-run FULL Stages 1 -> 6 policy checks (blacklist, trusted_tokens, recipient allowlist, recipient 7702 code!) (CRIT-02 fix)
		prep, denyOut := e.validateStages1To6TypedData(ctx, agent, e.signer.Address(), item.PayloadJSON, item.RequestDigest, false, false)
		if denyOut != nil {
			if denyOut.RuleCode == RuleKillSwitchActive {
				return item, denyOut, fmt.Errorf("cannot approve while kill switch is active")
			}
			_, _, _ = e.store.FinalizeApprovalRejected(approvalID, "TOCTOU re-check failed: "+denyOut.Reason, now)
			return nil, denyOut, fmt.Errorf("TOCTOU typed-data re-verification denied (%s): %s", denyOut.RuleCode, denyOut.Reason)
		}
		sigHex, _, _, _, _, serr := e.signer.SignTypedData(prep.td)
		if serr != nil {
			return nil, nil, serr
		}
		// Atomically mark EIP-3009 nonce used + commit budget + finalize approval in ONE bbolt write transaction! (CRIT-02 fix)
		updated, _, ferr := e.store.FinalizeApprovalApproved(approvalID, sigHex, time.Now().Unix(), &store.EIP3009ClaimLock{
			ChainID:  prep.chainID,
			Contract: prep.verifyingContract,
			NonceHex: prep.claims.NonceHex,
		})
		if ferr != nil {
			return nil, nil, ferr
		}
		return updated, &EvalOutcome{
			Decision:     DecisionAllow,
			RuleCode:     "HUMAN_APPROVED",
			Reason:       "human approved EIP-3009 signature",
			HumanSummary: item.HumanSummary,
			SignatureHex: sigHex,
		}, nil

	default:
		return nil, nil, fmt.Errorf("unknown approval kind %q", item.Kind)
	}
}

func (e *Engine) RejectPending(approvalID, reason string) (*store.ApprovalItem, error) {
	if strings.TrimSpace(reason) == "" {
		reason = "rejected by operator"
	}
	it, _, err := e.store.FinalizeApprovalRejected(approvalID, reason, time.Now().Unix())
	return it, err
}

func (e *Engine) checkKillSwitch(agentID, action string) *EvalOutcome {
	gFrozen, aFrozen, err := e.store.IsFrozen(agentID)
	if err != nil {
		return e.deny(agentID, action, RuleUpstreamError, "kill switch check failed: "+err.Error(), "")
	}
	if gFrozen || aFrozen {
		return e.deny(agentID, action, RuleKillSwitchActive, "emergency kill switch is active", "")
	}
	return nil
}

func (e *Engine) deny(agentID, action, ruleCode, reason, reqDigest string) *EvalOutcome {
	_, _ = e.store.AppendAudit(agentID, action, string(DecisionDeny), ruleCode, reason, reqDigest, "")
	e.enqueueWebhook(agentID, string(DecisionDeny), ruleCode, reason, "")
	return &EvalOutcome{
		Decision: DecisionDeny,
		RuleCode: ruleCode,
		Reason:   reason,
	}
}

func (e *Engine) enqueueWebhook(agentID, decision, ruleCode, summary, ref string) {
	if e.Policy().Server.WebhookURL == "" {
		return
	}
	ev := webhookEvent{
		Timestamp: time.Now().Unix(),
		AgentID:   agentID,
		Decision:  decision,
		RuleCode:  ruleCode,
		Summary:   summary,
		Ref:       ref,
	}
	select {
	case e.webhookJobs <- ev:
	default:
	}
}

// buildSafeWebhookHTTPClient enforces dial-time DNS IP verification (defeating DNS rebinding / nip.io SSRF)
// and blocks all HTTP 301/302 redirects (HIGH-02).
func (e *Engine) buildSafeWebhookHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			allowLoopback := e.Policy().Server.AllowLoopbackWebhook
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("webhook DNS lookup failed for %s: %w", host, err)
			}
			for _, ipAddr := range ips {
				if config.IsBlockedWebhookIP(ipAddr.IP, allowLoopback) {
					return nil, fmt.Errorf("webhook dial blocked by SSRF guard: %s resolved to restricted IP %s", host, ipAddr.IP.String())
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   4 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // Never follow HTTP redirects on webhook delivery!
		},
	}
}

func (e *Engine) webhookWorker() {
	client := e.buildSafeWebhookHTTPClient()
	for ev := range e.webhookJobs {
		target := e.Policy().Server.WebhookURL
		if target == "" {
			continue
		}
		body, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}
}

func buildHumanSummary(pol *config.Policy, dec *eth.DecodedCall, spends map[string]*big.Int) string {
	var parts []string
	for assetKey, amt := range spends {
		if amt == nil || amt.Sign() <= 0 {
			continue
		}
		if lim := pol.Asset(assetKey); lim != nil {
			parts = append(parts, eth.FormatTokenUnits(amt, lim.Decimals, lim.Symbol))
		} else {
			parts = append(parts, amt.String()+" ("+assetKey+")")
		}
	}
	base := "tx"
	if dec != nil && dec.HumanSummary != "" {
		base = dec.HumanSummary
	}
	if len(parts) > 0 {
		return fmt.Sprintf("%s [effective max spend: %s]", base, strings.Join(parts, ", "))
	}
	return base
}

func computeTxRequestDigest(req TxRequest, broadcast bool) string {
	raw, _ := json.Marshal(struct {
		Req       TxRequest `json:"req"`
		Broadcast bool      `json:"broadcast"`
	}{Req: req, Broadcast: broadcast})
	return sha256Hex(raw)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return "0x" + hex.EncodeToString(sum[:])
}

func firstOptString(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return strings.TrimSpace(s[0])
}
