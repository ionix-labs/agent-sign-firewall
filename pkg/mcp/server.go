package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ionix-labs/agent-sign-firewall/pkg/config"
	"github.com/ionix-labs/agent-sign-firewall/pkg/eth"
	"github.com/ionix-labs/agent-sign-firewall/pkg/firewall"
)

const (
	MCPProtocolVersion = "2025-06-18"
	MaxMCPBodyBytes    = 1 << 20
)

// ToolDef represents a pinned MCP tool descriptor.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type jsonRPCFrame struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpErrObj      `json:"error,omitempty"`
}

type mcpErrObj struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type mcpToolResult struct {
	Content []mcpTextContent `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

// Server provides MCP 2026 Stateless Streamable HTTP (`POST /mcp`) and `stdio` transports
// with pinned tool manifest SHA-256 integrity and strict anti-DNS-rebinding Origin guards.
type Server struct {
	engine       *firewall.Engine
	tools        []ToolDef
	manifestHash string
}

// NewServer builds an MCP server around the deterministic firewall engine and computes its immutable tool manifest SHA-256.
func NewServer(engine *firewall.Engine) *Server {
	tools := buildPinnedTools()
	canonical, _ := json.Marshal(tools)
	sum := sha256.Sum256(canonical)
	return &Server{
		engine:       engine,
		tools:        tools,
		manifestHash: "0x" + hex.EncodeToString(sum[:]),
	}
}

// ManifestHash returns the SHA-256 digest of all registered MCP tool names, descriptions, and schemas.
func (s *Server) ManifestHash() string { return s.manifestHash }

// ServeHTTP handles MCP Stateless Streamable HTTP (`POST /mcp`) enforcing:
// 1. Strict `Origin` header allowlist against DNS Rebinding (403 Forbidden);
// 2. Strict `Content-Type: application/json` against browser form Simple-POST CSRF (415);
// 3. Constant-time Agent Bearer Token authentication (401).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")

	// 1. Anti-DNS-Rebinding Origin verification (MUST per MCP Streamable HTTP security spec)
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !s.isOriginAllowed(origin) {
			http.Error(w, "MCP Forbidden: Origin rejected (DNS rebinding protection)", http.StatusForbidden)
			return
		}
	}

	if r.Method != http.MethodPost {
		http.Error(w, "MCP Stateless Streamable HTTP requires POST", http.StatusMethodNotAllowed)
		return
	}

	// 2. Reject browser Simple-POST Content-Types (application/x-www-form-urlencoded, text/plain, multipart/form-data)
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "application/json") {
		http.Error(w, "Unsupported Media Type: Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}

	// 3. Agent authentication
	agentID, token := extractMCPAuth(r)
	agent, err := s.engine.AuthenticateAgent(agentID, token)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(jsonRPCReply{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &mcpErrObj{Code: -32001, Message: "MCP authentication failed: " + err.Error()},
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxMCPBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}

	reply, hasReply := s.ProcessJSONRPCFrame(r.Context(), agent, raw)
	if !hasReply {
		// Notification (e.g. notifications/initialized) -> 202 Accepted with empty body
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

func (s *Server) isOriginAllowed(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	allowed := s.engine.Policy().Server.AllowedOrigins
	if len(allowed) == 0 {
		return host == "localhost" || host == "127.0.0.1" || host == "::1"
	}
	for _, a := range allowed {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == origin || a == host {
			return true
		}
	}
	return false
}

func extractMCPAuth(r *http.Request) (string, string) {
	agentID := strings.TrimSpace(r.Header.Get("X-Agent-ID"))
	token := strings.TrimSpace(r.Header.Get("X-Agent-Token"))
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); token == "" && strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		token = strings.TrimSpace(auth[7:])
	}
	if agentID == "" && strings.Contains(token, ":") {
		parts := strings.SplitN(token, ":", 2)
		agentID = parts[0]
		token = parts[1]
	}
	return agentID, token
}

// ServeStdio runs newline-delimited MCP JSON-RPC over in/out for a pre-authenticated local agent process.
// Zero log noise is ever written to `out`.
func (s *Server) ServeStdio(ctx context.Context, agent config.AgentPolicy, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), MaxMCPBodyBytes)
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		reply, hasReply := s.ProcessJSONRPCFrame(ctx, agent, line)
		if !hasReply {
			continue
		}
		encoded, err := json.Marshal(reply)
		if err != nil {
			continue
		}
		encoded = append(encoded, '\n')
		if _, err := out.Write(encoded); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// ProcessJSONRPCFrame handles one MCP JSON-RPC message and returns (reply, shouldRespond).
func (s *Server) ProcessJSONRPCFrame(ctx context.Context, agent config.AgentPolicy, raw []byte) (jsonRPCReply, bool) {
	var frame jsonRPCFrame
	if err := json.Unmarshal(raw, &frame); err != nil {
		return jsonRPCReply{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &mcpErrObj{Code: -32700, Message: "parse error: " + err.Error()},
		}, true
	}

	// JSON-RPC notifications have no ID and expect no reply
	if len(frame.ID) == 0 || strings.HasPrefix(frame.Method, "notifications/") {
		return jsonRPCReply{}, false
	}

	switch frame.Method {
	case "initialize":
		return jsonRPCReply{
			JSONRPC: "2.0",
			ID:      frame.ID,
			Result: map[string]any{
				"protocolVersion": MCPProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":             "agent-sign-firewall",
					"version":          "0.1.0",
					"toolManifestHash": s.manifestHash,
				},
			},
		}, true

	case "ping":
		return jsonRPCReply{JSONRPC: "2.0", ID: frame.ID, Result: map[string]any{}}, true

	case "tools/list":
		return jsonRPCReply{
			JSONRPC: "2.0",
			ID:      frame.ID,
			Result: map[string]any{
				"tools":            s.tools,
				"toolManifestHash": s.manifestHash,
			},
		}, true

	case "tools/call":
		var callParams struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(frame.Params, &callParams); err != nil {
			return jsonRPCReply{
				JSONRPC: "2.0",
				ID:      frame.ID,
				Error:   &mcpErrObj{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			}, true
		}
		toolRes := s.executeTool(ctx, agent, callParams.Name, callParams.Arguments)
		return jsonRPCReply{
			JSONRPC: "2.0",
			ID:      frame.ID,
			Result:  toolRes,
		}, true

	default:
		return jsonRPCReply{
			JSONRPC: "2.0",
			ID:      frame.ID,
			Error:   &mcpErrObj{Code: -32601, Message: fmt.Sprintf("MCP method %q not found", frame.Method)},
		}, true
	}
}

func (s *Server) executeTool(ctx context.Context, agent config.AgentPolicy, name string, rawArgs json.RawMessage) mcpToolResult {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}

	switch name {
	case "wallet_info":
		clean, del, _ := s.engine.CheckSignerEIP7702Health(ctx)
		usage, _ := s.engine.Store().GetUsageSnapshot(s.engine.Policy(), time.Now().Unix())
		gFrozen, aFrozen, _ := s.engine.Store().IsFrozen(agent.ID)
		return jsonToolResult(map[string]any{
			"signerAddress":    s.engine.SignerAddress(),
			"agentId":          agent.ID,
			"allowedChainIds":  s.engine.Policy().AllowedChainIDs,
			"eip7702Clean":     clean,
			"eip7702Delegate":  del,
			"killSwitchActive": gFrozen || aFrozen,
			"toolManifestHash": s.manifestHash,
			"usage24h":         usage,
		}, false)

	case "policy_check", "simulate_tx":
		var args struct {
			To       string `json:"to"`
			ValueWei string `json:"valueWei,omitempty"`
			DataHex  string `json:"dataHex,omitempty"`
			ChainID  uint64 `json:"chainId,omitempty"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return textToolError("invalid arguments: " + err.Error())
		}
		out := s.engine.SimulateOnly(ctx, agent, firewall.TxRequest{
			ChainID:  args.ChainID,
			To:       args.To,
			ValueHex: normalizeValueArg(args.ValueWei),
			DataHex:  args.DataHex,
		})
		return jsonToolResult(out, out.Decision == firewall.DecisionDeny)

	case "request_transfer":
		var args struct {
			To             string `json:"to"`
			AmountRaw      string `json:"amountRaw"`
			TokenAddr      string `json:"tokenAddress,omitempty"` // Empty or "native" for native ETH/BNB
			ChainID        uint64 `json:"chainId,omitempty"`
			IdempotencyKey string `json:"idempotencyKey,omitempty"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return textToolError("invalid arguments: " + err.Error())
		}
		req, err := buildTransferTxRequest(args.To, args.AmountRaw, args.TokenAddr, args.ChainID)
		if err != nil {
			return textToolError(err.Error())
		}
		out := s.engine.EvaluateTx(ctx, agent, req, true, args.IdempotencyKey)
		return jsonToolResult(out, out.Decision == firewall.DecisionDeny)

	case "request_contract_call":
		var args struct {
			To             string `json:"to"`
			ValueWei       string `json:"valueWei,omitempty"`
			DataHex        string `json:"dataHex"`
			GasLimit       uint64 `json:"gasLimit,omitempty"`
			ChainID        uint64 `json:"chainId,omitempty"`
			IdempotencyKey string `json:"idempotencyKey,omitempty"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return textToolError("invalid arguments: " + err.Error())
		}
		gasHex := ""
		if args.GasLimit > 0 {
			gasHex = eth.FormatHexUint64(args.GasLimit)
		}
		out := s.engine.EvaluateTx(ctx, agent, firewall.TxRequest{
			ChainID:  args.ChainID,
			To:       args.To,
			ValueHex: normalizeValueArg(args.ValueWei),
			DataHex:  args.DataHex,
			GasHex:   gasHex,
		}, true, args.IdempotencyKey)
		return jsonToolResult(out, out.Decision == firewall.DecisionDeny)

	case "request_eip3009_auth":
		var args struct {
			TokenAddress   string `json:"tokenAddress"`
			TokenName      string `json:"tokenName"`
			TokenVersion   string `json:"tokenVersion"`
			ChainID        uint64 `json:"chainId"`
			To             string `json:"to"`
			ValueRaw       string `json:"valueRaw"`
			TTLSeconds     uint64 `json:"ttlSeconds,omitempty"`
			ValidBefore    uint64 `json:"validBefore,omitempty"`
			NonceHex       string `json:"nonceHex"`
			IdempotencyKey string `json:"idempotencyKey,omitempty"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return textToolError("invalid arguments: " + err.Error())
		}
		if args.TTLSeconds == 0 {
			args.TTLSeconds = 600
		}
		if args.TokenName == "" {
			args.TokenName = "Test USD Coin"
		}
		if args.TokenVersion == "" {
			args.TokenVersion = "2"
		}
		now := uint64(time.Now().Unix())
		validBefore := args.ValidBefore
		if validBefore == 0 {
			validBefore = now + args.TTLSeconds
		}
		tdPayload := map[string]any{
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
				"name":              args.TokenName,
				"version":           args.TokenVersion,
				"chainId":           strconv.FormatUint(args.ChainID, 10),
				"verifyingContract": args.TokenAddress,
			},
			"message": map[string]any{
				"from":        s.engine.SignerAddress(),
				"to":          args.To,
				"value":       args.ValueRaw,
				"validAfter":  "0",
				"validBefore": strconv.FormatUint(validBefore, 10),
				"nonce":       args.NonceHex,
			},
		}
		rawTD, _ := json.Marshal(tdPayload)
		out := s.engine.EvaluateTypedData(ctx, agent, s.engine.SignerAddress(), rawTD, args.IdempotencyKey)
		return jsonToolResult(map[string]any{
			"outcome":     out,
			"validAfter":  0,
			"validBefore": validBefore,
			"nonce":       args.NonceHex,
			"from":        s.engine.SignerAddress(),
		}, out.Decision == firewall.DecisionDeny)

	case "approval_status":
		var args struct {
			ApprovalID string `json:"approvalId"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.ApprovalID) == "" {
			return textToolError("approvalId is required")
		}
		item, err := s.engine.Store().GetApproval(strings.TrimSpace(args.ApprovalID), time.Now().Unix())
		if err != nil {
			return textToolError(err.Error())
		}
		// Never leak internal agent configs; return safe status view
		return jsonToolResult(map[string]any{
			"id":            item.ID,
			"status":        item.Status,
			"humanSummary":  item.HumanSummary,
			"expiresAtUnix": item.ExpiresAtUnix,
			"resultHex":     item.ResultHex,
			"rejectReason":  item.RejectReason,
		}, false)

	default:
		return textToolError(fmt.Sprintf("unknown MCP tool %q", name))
	}
}

func buildTransferTxRequest(to, amountRaw, tokenAddr string, chainID uint64) (firewall.TxRequest, error) {
	amt, err := eth.ParseHexBig(amountRaw)
	if err != nil || amt.Sign() < 0 {
		return firewall.TxRequest{}, fmt.Errorf("invalid amountRaw %q", amountRaw)
	}
	tok := strings.TrimSpace(tokenAddr)
	if tok == "" || strings.EqualFold(tok, config.NativeAssetKey) {
		return firewall.TxRequest{
			ChainID:  chainID,
			To:       to,
			ValueHex: eth.FormatHexBig(amt),
		}, nil
	}
	to20, err := eth.ParseExactAddress20(to)
	if err != nil {
		return firewall.TxRequest{}, fmt.Errorf("invalid recipient address: %w", err)
	}
	if amt.BitLen() > 256 {
		return firewall.TxRequest{}, fmt.Errorf("amount exceeds uint256")
	}
	// Encode canonical 68-byte ERC20.transfer(address,uint256) calldata
	var calldata [68]byte
	selBytes, _ := hex.DecodeString(eth.SelectorERC20Transfer[2:])
	copy(calldata[0:4], selBytes)
	copy(calldata[4+12:36], to20[:])
	ab := amt.Bytes()
	copy(calldata[68-len(ab):68], ab)

	return firewall.TxRequest{
		ChainID:  chainID,
		To:       tok,
		ValueHex: "0x0",
		DataHex:  "0x" + hex.EncodeToString(calldata[:]),
	}, nil
}

func normalizeValueArg(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "0x0"
	}
	if bi, err := eth.ParseHexBig(v); err == nil {
		return eth.FormatHexBig(bi)
	}
	return v
}

func jsonToolResult(v any, isErr bool) mcpToolResult {
	b, _ := json.MarshalIndent(v, "", "  ")
	return mcpToolResult{
		Content: []mcpTextContent{{Type: "text", Text: string(b)}},
		IsError: isErr,
	}
}

func textToolError(msg string) mcpToolResult {
	return mcpToolResult{
		Content: []mcpTextContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func buildPinnedTools() []ToolDef {
	return []ToolDef{
		{
			Name:        "wallet_info",
			Description: "Inspect isolated signer address, EIP-7702 delegation health, kill-switch status, pinned tool manifest hash, and 24h remaining budgets.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "policy_check",
			Description: "Dry-run deterministic policy & pending-state EVM trace simulation without reserving budget or signing.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"to":       map[string]any{"type": "string", "description": "20-byte 0x target address"},
					"valueWei": map[string]any{"type": "string", "description": "Native wei amount (decimal or 0x hex)"},
					"dataHex":  map[string]any{"type": "string", "description": "Optional 0x hex calldata"},
					"chainId":  map[string]any{"type": "integer"},
				},
				"required": []string{"to"},
			},
		},
		{
			Name:        "simulate_tx",
			Description: "Alias of policy_check returning detailed callTracer + event-log asset outflow breakdown.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"to":       map[string]any{"type": "string"},
					"valueWei": map[string]any{"type": "string"},
					"dataHex":  map[string]any{"type": "string"},
					"chainId":  map[string]any{"type": "integer"},
				},
				"required": []string{"to"},
			},
		},
		{
			Name:        "request_transfer",
			Description: "Request a policy-enforced native coin or ERC-20 transfer through the isolated signer (never exposes private keys).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"to":             map[string]any{"type": "string", "description": "Whitelisted recipient 0x address"},
					"amountRaw":      map[string]any{"type": "string", "description": "Exact integer amount in wei or smallest token unit"},
					"tokenAddress":   map[string]any{"type": "string", "description": "ERC-20 contract address, or omit/'native' for ETH/BNB"},
					"chainId":        map[string]any{"type": "integer"},
					"idempotencyKey": map[string]any{"type": "string", "description": "Optional deduplication key preventing retry double-spend"},
				},
				"required": []string{"to", "amountRaw"},
			},
		},
		{
			Name:        "request_contract_call",
			Description: "Request a whitelisted smart-contract call subject to selector allowlist, trace simulation, and atomic spend limits.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"to":             map[string]any{"type": "string"},
					"dataHex":        map[string]any{"type": "string"},
					"valueWei":       map[string]any{"type": "string"},
					"gasLimit":       map[string]any{"type": "integer"},
					"chainId":        map[string]any{"type": "integer"},
					"idempotencyKey": map[string]any{"type": "string"},
				},
				"required": []string{"to", "dataHex"},
			},
		},
		{
			Name:        "request_eip3009_auth",
			Description: "Request a domain-locked, short-TTL EIP-3009 TransferWithAuthorization signature for x402 / stablecoin settlement.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"tokenAddress": map[string]any{"type": "string"},
					"tokenName":    map[string]any{"type": "string"},
					"tokenVersion": map[string]any{"type": "string"},
					"chainId":      map[string]any{"type": "integer"},
					"to":           map[string]any{"type": "string"},
					"valueRaw":     map[string]any{"type": "string"},
					"ttlSeconds":     map[string]any{"type": "integer"},
					"validBefore":    map[string]any{"type": "integer"},
					"nonceHex":       map[string]any{"type": "string", "description": "32-byte 0x hex authorization nonce"},
					"idempotencyKey": map[string]any{"type": "string"},
				},
				"required": []string{"tokenAddress", "chainId", "to", "valueRaw", "nonceHex"},
			},
		},
		{
			Name:        "approval_status",
			Description: "Poll the status of an escalated transaction or EIP-3009 request awaiting human approval.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"approvalId": map[string]any{"type": "string"},
				},
				"required": []string{"approvalId"},
			},
		},
	}
}
