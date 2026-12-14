package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/firewall"
)

const (
	MaxRPCBodyBytes = 1 << 20 // 1 MiB body limit (R4-11)
	MaxBatchItems   = 16      // Cap JSON-RPC batch array size (R4-11)

	CodeFirewallDenied    = -32010
	CodeApprovalEscalated = -32020
	CodeAuthUnauthorized  = -32001
)

// Exact 17 read-only methods permitted for transparent upstream forwarding (Section 3 of Architecture V2.2).
var readOnlyAllowlist = map[string]bool{
	"eth_chainId":               true,
	"eth_blockNumber":           true,
	"eth_getBalance":            true,
	"eth_getCode":               true,
	"eth_call":                  true,
	"eth_estimateGas":           true,
	"eth_gasPrice":              true,
	"eth_maxPriorityFeePerGas":  true,
	"eth_feeHistory":            true,
	"eth_getTransactionCount":   true,
	"eth_getTransactionByHash":  true,
	"eth_getTransactionReceipt": true,
	"eth_getBlockByNumber":      true,
	"eth_getBlockByHash":        true,
	"eth_getLogs":               true,
	"net_version":               true,
	"web3_clientVersion":        true,
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcErrorObj struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcErrorObj    `json:"error,omitempty"`
}

// Handler implements the Fail-Closed Ethereum JSON-RPC signing proxy.
type Handler struct {
	engine *firewall.Engine
}

// NewHandler constructs an HTTP JSON-RPC proxy backed by the 8-stage firewall engine.
func NewHandler(engine *firewall.Engine) *Handler {
	return &Handler{engine: engine}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(errResp(nil, -32600, "method not allowed; use POST", nil))
		return
	}

	// Authenticate EVERY request (including read-only methods) via X-Agent-ID + X-Agent-Token / Authorization Bearer (R4-11)
	agentID, token := extractAgentCredentials(r)
	agent, err := h.engine.AuthenticateAgent(agentID, token)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(errResp(nil, CodeAuthUnauthorized, "agent authentication failed: "+err.Error(), nil))
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxRPCBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_ = json.NewEncoder(w).Encode(errResp(nil, -32600, "request body exceeds 1 MiB limit or unreadable", nil))
		return
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(errResp(nil, -32700, "empty JSON-RPC payload", nil))
		return
	}

	idemKey := strings.TrimSpace(r.Header.Get("X-Idempotency-Key"))

	// Batch JSON-RPC request
	if trimmed[0] == '[' {
		var batch []rpcRequest
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			_ = json.NewEncoder(w).Encode(errResp(nil, -32700, "invalid JSON-RPC batch: "+err.Error(), nil))
			return
		}
		if len(batch) == 0 || len(batch) > MaxBatchItems {
			_ = json.NewEncoder(w).Encode(errResp(nil, -32600,
				fmt.Sprintf("JSON-RPC batch size %d violates limit [1, %d]", len(batch), MaxBatchItems), nil))
			return
		}
		resps := make([]rpcResponse, 0, len(batch))
		for i, item := range batch {
			subIdem := ""
			if idemKey != "" {
				subIdem = fmt.Sprintf("%s#%d", idemKey, i)
			}
			resps = append(resps, h.dispatchOne(r.Context(), agent, item, subIdem))
		}
		_ = json.NewEncoder(w).Encode(resps)
		return
	}

	var single rpcRequest
	if err := json.Unmarshal(trimmed, &single); err != nil {
		_ = json.NewEncoder(w).Encode(errResp(nil, -32700, "invalid JSON-RPC object: "+err.Error(), nil))
		return
	}
	resp := h.dispatchOne(r.Context(), agent, single, idemKey)
	_ = json.NewEncoder(w).Encode(resp)
}

func extractAgentCredentials(r *http.Request) (string, string) {
	agentID := strings.TrimSpace(r.Header.Get("X-Agent-ID"))
	token := strings.TrimSpace(r.Header.Get("X-Agent-Token"))
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); token == "" && strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		token = strings.TrimSpace(auth[7:])
	}
	// Support "agentId:token" packed bearer format as convenience for standard Web3 SDKs that only allow one header/URL token
	if agentID == "" && strings.Contains(token, ":") {
		parts := strings.SplitN(token, ":", 2)
		agentID = parts[0]
		token = parts[1]
	}
	return agentID, token
}

func (h *Handler) dispatchOne(ctx context.Context, agent config.AgentPolicy, req rpcRequest, idemKey string) rpcResponse {
	id := req.ID
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	method := strings.TrimSpace(req.Method)
	if method == "" {
		return errResp(id, -32600, "missing method", nil)
	}

	// 1. Controlled identity query: never leak upstream unlocked accounts
	if method == "eth_accounts" || method == "eth_requestAccounts" {
		return okResp(id, []string{h.engine.SignerAddress()})
	}

	// 2. Strict 17-method read-only allowlist forwarding
	if readOnlyAllowlist[method] {
		var params any = []any{}
		if len(req.Params) > 0 && !bytes.Equal(bytes.TrimSpace(req.Params), []byte("null")) {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				return errResp(id, -32602, "invalid params: "+err.Error(), nil)
			}
		}
		rawRes, err := h.engine.UpstreamRPC().CallRaw(ctx, method, params)
		if err != nil {
			if rpcErr, ok := err.(*eth.RPCError); ok {
				return errResp(id, rpcErr.Code, rpcErr.Message, rpcErr.Data)
			}
			return errResp(id, -32603, err.Error(), nil)
		}
		return okResp(id, rawRes)
	}

	// 3. Intercepted signing & transaction methods
	switch method {
	case "eth_sendTransaction", "eth_signTransaction":
		var params []firewall.TxRequest
		if err := json.Unmarshal(req.Params, &params); err != nil || len(params) < 1 {
			return errResp(id, -32602, "expected [txObject] parameter", nil)
		}
		broadcast := method == "eth_sendTransaction"
		out := h.engine.EvaluateTx(ctx, agent, params[0], broadcast, idemKey)
		if out.Decision == firewall.DecisionAllow {
			if broadcast {
				return okResp(id, out.TxHash)
			}
			return okResp(id, out.RawSignedHex)
		}
		return outcomeToRPCError(id, out)

	case "eth_sendRawTransaction":
		var params []string
		if err := json.Unmarshal(req.Params, &params); err != nil || len(params) < 1 {
			return errResp(id, -32602, "expected [rawTxHex] parameter", nil)
		}
		out := h.engine.EvaluateRawTx(ctx, agent, params[0], idemKey)
		if out.Decision == firewall.DecisionAllow {
			return okResp(id, out.TxHash)
		}
		return outcomeToRPCError(id, out)

	case "eth_signTypedData_v4":
		var rawParams []json.RawMessage
		if err := json.Unmarshal(req.Params, &rawParams); err != nil || len(rawParams) < 2 {
			return errResp(id, -32602, "expected [address, typedDataJson] parameters", nil)
		}
		var signerAddr string
		if err := json.Unmarshal(rawParams[0], &signerAddr); err != nil {
			return errResp(id, -32602, "first param must be signer address string", nil)
		}
		typedBytes, err := extractTypedDataBytes(rawParams[1])
		if err != nil {
			return errResp(id, -32602, err.Error(), nil)
		}
		out := h.engine.EvaluateTypedData(ctx, agent, signerAddr, typedBytes, idemKey)
		if out.Decision == firewall.DecisionAllow {
			return okResp(id, out.SignatureHex)
		}
		return outcomeToRPCError(id, out)

	case "personal_sign":
		var params []string
		if err := json.Unmarshal(req.Params, &params); err != nil || len(params) < 1 {
			return errResp(id, -32602, "expected [data, address] parameters", nil)
		}
		msgBytes := decodePersonalSignInput(params[0])
		out := h.engine.EvaluatePersonalSign(ctx, agent, msgBytes)
		if out.Decision == firewall.DecisionAllow {
			return okResp(id, out.SignatureHex)
		}
		return outcomeToRPCError(id, out)

	case "eth_sign", "eth_signAuthorization", "wallet_signAuthorization",
		"eth_signTypedData", "eth_signTypedData_v3", "wallet_sendCalls":
		out := h.engine.DenyDangerousMethod(agent.ID, method, "blind/downgrade/7702-auth signing method forbidden")
		return outcomeToRPCError(id, out)

	default:
		// Fail-closed: block anvil_*, debug_*, admin_*, miner_*, txpool_*, and any unknown RPC method!
		out := h.engine.DenyDangerousMethod(agent.ID, method, "method not in read-only allowlist")
		return outcomeToRPCError(id, out)
	}
}

func extractTypedDataBytes(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty typedData payload")
	}
	if trimmed[0] == '{' {
		// Passed directly as JSON object: raw bytes preserve duplicate keys for RejectDuplicateJSONKeys!
		return trimmed, nil
	}
	var asStr string
	if err := json.Unmarshal(trimmed, &asStr); err != nil {
		return nil, fmt.Errorf("typedData must be JSON string or object: %w", err)
	}
	return []byte(asStr), nil
}

func decodePersonalSignInput(s string) []byte {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if b, err := eth.ParseHexBytes(s); err == nil {
			return b
		}
	}
	return []byte(s)
}

func outcomeToRPCError(id json.RawMessage, out *firewall.EvalOutcome) rpcResponse {
	code := CodeFirewallDenied
	if out.Decision == firewall.DecisionEscalate {
		code = CodeApprovalEscalated
	}
	return errResp(id, code, fmt.Sprintf("[%s] %s", out.RuleCode, out.Reason), map[string]any{
		"decision":   out.Decision,
		"ruleCode":   out.RuleCode,
		"approvalId": out.ApprovalID,
	})
}

func okResp(id json.RawMessage, res any) rpcResponse {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  res,
	}
}

func errResp(id json.RawMessage, code int, msg string, data any) rpcResponse {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &rpcErrorObj{
			Code:    code,
			Message: msg,
			Data:    data,
		},
	}
}
