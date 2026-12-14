package eth

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrRPCQuorumMismatch is returned when configured multi-RPC quorum endpoints disagree on security-critical state.
var ErrRPCQuorumMismatch = errors.New("multi-RPC quorum consensus mismatch")

// RPCError models a JSON-RPC 2.0 error object returned by an EVM node.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if len(e.Data) > 0 {
		return fmt.Sprintf("rpc error %d: %s (%s)", e.Code, e.Message, string(e.Data))
	}
	return fmt.Sprintf("rpc error %d: %s", e.Code, e.Message)
}

// IsDeterministicRPCRejection reports whether err is an explicit JSON-RPC application rejection from the node
// (meaning the transaction was definitely NOT accepted into the mempool, safe to rollback nonce & reservation)
// rather than an ambiguous transport timeout / EOF where the transaction may already be in flight (HIGH-03).
func IsDeterministicRPCRejection(err error) bool {
	if err == nil {
		return false
	}
	var rpcErr *RPCError
	if !errors.As(err, &rpcErr) {
		return false
	}
	msg := strings.ToLower(rpcErr.Message)
	if strings.Contains(msg, "already known") || strings.Contains(msg, "known transaction") {
		return false
	}
	return true
}

type jsonRPCReq struct {
	JSONRPC string `json:"jsonrpc"`
	ID      uint64 `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type jsonRPCResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *RPCError       `json:"error,omitempty"`
}

// CallMsg represents an EVM transaction call object for eth_call / eth_estimateGas / debug_traceCall.
type CallMsg struct {
	From                 string `json:"from,omitempty"`
	To                   string `json:"to,omitempty"`
	Gas                  string `json:"gas,omitempty"`
	GasPrice             string `json:"gasPrice,omitempty"`
	MaxFeePerGas         string `json:"maxFeePerGas,omitempty"`
	MaxPriorityFeePerGas string `json:"maxPriorityFeePerGas,omitempty"`
	Value                string `json:"value,omitempty"`
	Data                 string `json:"data,omitempty"`
}

// TraceLog represents an EVM event log entry inside debug_traceCall(callTracer, withLog=true).
type TraceLog struct {
	Address string   `json:"address"`
	Topics  []string `json:"topics"`
	Data    string   `json:"data"`
}

// CallTraceFrame represents a node in the callTracer execution tree.
type CallTraceFrame struct {
	Type         string           `json:"type"`
	From         string           `json:"from"`
	To           string           `json:"to,omitempty"`
	Value        string           `json:"value,omitempty"`
	Gas          string           `json:"gas,omitempty"`
	GasUsed      string           `json:"gasUsed,omitempty"`
	Input        string           `json:"input,omitempty"`
	Output       string           `json:"output,omitempty"`
	Error        string           `json:"error,omitempty"`
	RevertReason string           `json:"revertReason,omitempty"`
	Logs         []TraceLog       `json:"logs,omitempty"`
	Calls        []CallTraceFrame `json:"calls,omitempty"`
}

// TxReceipt captures essential fields of eth_getTransactionReceipt.
type TxReceipt struct {
	TransactionHash string `json:"transactionHash"`
	BlockNumber     string `json:"blockNumber"`
	Status          string `json:"status"`
	ContractAddress string `json:"contractAddress,omitempty"`
	GasUsed         string `json:"gasUsed"`
}

// RPCClient supports single or multi-RPC quorum read verification plus optional private/MEV-protected broadcast routing.
type RPCClient struct {
	readEndpoints     []string
	broadcastEndpoint string
	httpClient        *http.Client
	nextID            atomic.Uint64
}

// NewRPCClient creates an upstream EVM RPC client from a single endpoint.
func NewRPCClient(endpoint string, timeout time.Duration) *RPCClient {
	return NewQuorumRPCClient([]string{endpoint}, "", timeout)
}

// NewQuorumRPCClient creates an RPC client backed by 1..N read endpoints (for multi-RPC quorum consensus)
// and an optional dedicated private broadcast endpoint (Flashbots Protect / Puissant / TEE Gateway).
func NewQuorumRPCClient(readEndpoints []string, broadcastEndpoint string, timeout time.Duration) *RPCClient {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	var cleaned []string
	for _, u := range readEndpoints {
		u = strings.TrimSpace(u)
		if u != "" {
			cleaned = append(cleaned, u)
		}
	}
	bcast := strings.TrimSpace(broadcastEndpoint)
	if bcast == "" && len(cleaned) > 0 {
		bcast = cleaned[0]
	}
	return &RPCClient{
		readEndpoints:     cleaned,
		broadcastEndpoint: bcast,
		httpClient: &http.Client{
			Timeout: timeout,
		},
	}
}

func (c *RPCClient) Endpoint() string {
	if len(c.readEndpoints) == 0 {
		return ""
	}
	return c.readEndpoints[0]
}

func (c *RPCClient) ReadEndpoints() []string     { return append([]string(nil), c.readEndpoints...) }
func (c *RPCClient) BroadcastEndpoint() string   { return c.broadcastEndpoint }
func (c *RPCClient) HasQuorum() bool             { return len(c.readEndpoints) > 1 }

// ReplicaClient returns a single-endpoint RPCClient view over readEndpoints[idx].
func (c *RPCClient) ReplicaClient(idx int) *RPCClient {
	return &RPCClient{
		readEndpoints:     []string{c.readEndpoints[idx]},
		broadcastEndpoint: c.broadcastEndpoint,
		httpClient:        c.httpClient,
	}
}

func (c *RPCClient) callEndpointRaw(ctx context.Context, endpoint, method string, params any) (json.RawMessage, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("upstream rpc %s: empty endpoint", method)
	}
	if params == nil {
		params = []any{}
	}
	reqObj := jsonRPCReq{
		JSONRPC: "2.0",
		ID:      c.nextID.Add(1),
		Method:  method,
		Params:  params,
	}
	body, err := json.Marshal(reqObj)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upstream rpc %s transport error: %w", method, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("upstream rpc %s http %d: %s", method, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var rpcResp jsonRPCResp
	if err := json.Unmarshal(raw, &rpcResp); err != nil {
		return nil, fmt.Errorf("upstream rpc %s decode error: %w", method, err)
	}
	if rpcResp.Error != nil {
		return nil, rpcResp.Error
	}
	return rpcResp.Result, nil
}

// CallRaw executes a JSON-RPC method against the primary read endpoint (falling back to secondary read replicas ONLY on transport failure).
func (c *RPCClient) CallRaw(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if len(c.readEndpoints) == 0 {
		return nil, fmt.Errorf("upstream rpc %s: no read endpoints configured", method)
	}
	var lastErr error
	for _, ep := range c.readEndpoints {
		res, err := c.callEndpointRaw(ctx, ep, method, params)
		if err == nil {
			return res, nil
		}
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			return nil, err
		}
		lastErr = err
	}
	return nil, lastErr
}

// Call executes a JSON-RPC call and unmarshals the result into out.
func (c *RPCClient) Call(ctx context.Context, method string, params any, out any) error {
	res, err := c.CallRaw(ctx, method, params)
	if err != nil {
		return err
	}
	if out == nil || len(res) == 0 || bytes.Equal(bytes.TrimSpace(res), []byte("null")) {
		return nil
	}
	return json.Unmarshal(res, out)
}

func ParseHexUint64(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0x" || s == "0X" {
		return 0, nil
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return strconv.ParseUint(s[2:], 16, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

func FormatHexUint64(v uint64) string {
	return "0x" + strconv.FormatUint(v, 16)
}

func ParseHexBig(s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0x" || s == "0X" {
		return big.NewInt(0), nil
	}
	return parseStringBigInt(s)
}

func FormatHexBig(bi *big.Int) string {
	if bi == nil || bi.Sign() <= 0 {
		return "0x0"
	}
	return "0x" + bi.Text(16)
}

// ChainID queries eth_chainId across ALL configured quorum read endpoints in parallel and fails closed on mismatch.
func (c *RPCClient) ChainID(ctx context.Context) (uint64, error) {
	if len(c.readEndpoints) <= 1 {
		var hexStr string
		if err := c.Call(ctx, "eth_chainId", []any{}, &hexStr); err != nil {
			return 0, err
		}
		return ParseHexUint64(hexStr)
	}
	type resItem struct {
		cid uint64
		err error
	}
	results := make([]resItem, len(c.readEndpoints))
	var wg sync.WaitGroup
	for i, ep := range c.readEndpoints {
		wg.Add(1)
		go func(idx int, endpoint string) {
			defer wg.Done()
			raw, err := c.callEndpointRaw(ctx, endpoint, "eth_chainId", []any{})
			if err != nil {
				results[idx] = resItem{err: err}
				return
			}
			var hexStr string
			if err := json.Unmarshal(raw, &hexStr); err != nil {
				results[idx] = resItem{err: err}
				return
			}
			v, err := ParseHexUint64(hexStr)
			results[idx] = resItem{cid: v, err: err}
		}(i, ep)
	}
	wg.Wait()

	for i, r := range results {
		if r.err != nil {
			return 0, fmt.Errorf("quorum rpc[%d] eth_chainId failed: %w", i, r.err)
		}
		if i > 0 && r.cid != results[0].cid {
			return 0, fmt.Errorf("%w: eth_chainId disagreement (%d vs %d)", ErrRPCQuorumMismatch, results[0].cid, r.cid)
		}
	}
	return results[0].cid, nil
}

func (c *RPCClient) BlockNumber(ctx context.Context) (uint64, error) {
	var hexStr string
	if err := c.Call(ctx, "eth_blockNumber", []any{}, &hexStr); err != nil {
		return 0, err
	}
	return ParseHexUint64(hexStr)
}

// GetCode queries eth_getCode across ALL configured quorum read endpoints in parallel and fails closed if any node disagrees!
// Defends against a compromised/malicious RPC hiding `0xef0100` EIP-7702 delegation bytecode.
func (c *RPCClient) GetCode(ctx context.Context, addr string, blockTag string) ([]byte, error) {
	if blockTag == "" {
		blockTag = "pending"
	}
	if len(c.readEndpoints) <= 1 {
		var hexCode string
		if err := c.Call(ctx, "eth_getCode", []any{addr, blockTag}, &hexCode); err != nil {
			return nil, err
		}
		return ParseHexBytes(hexCode)
	}

	type codeRes struct {
		code []byte
		err  error
	}
	results := make([]codeRes, len(c.readEndpoints))
	var wg sync.WaitGroup
	for i, ep := range c.readEndpoints {
		wg.Add(1)
		go func(idx int, endpoint string) {
			defer wg.Done()
			raw, err := c.callEndpointRaw(ctx, endpoint, "eth_getCode", []any{addr, blockTag})
			if err != nil {
				results[idx] = codeRes{err: err}
				return
			}
			var hexCode string
			if err := json.Unmarshal(raw, &hexCode); err != nil {
				results[idx] = codeRes{err: err}
				return
			}
			b, err := ParseHexBytes(hexCode)
			results[idx] = codeRes{code: b, err: err}
		}(i, ep)
	}
	wg.Wait()

	for i, r := range results {
		if r.err != nil {
			return nil, fmt.Errorf("quorum rpc[%d] eth_getCode(%s) failed: %w", i, addr, r.err)
		}
		if i > 0 && !bytes.Equal(r.code, results[0].code) {
			return nil, fmt.Errorf("%w: eth_getCode(%s) bytecode disagreement across upstream RPCs", ErrRPCQuorumMismatch, addr)
		}
	}
	return results[0].code, nil
}

func (c *RPCClient) GetBalance(ctx context.Context, addr string, blockTag string) (*big.Int, error) {
	if blockTag == "" {
		blockTag = "latest"
	}
	var hexBal string
	if err := c.Call(ctx, "eth_getBalance", []any{addr, blockTag}, &hexBal); err != nil {
		return nil, err
	}
	return ParseHexBig(hexBal)
}

// GetTransactionCount queries pending nonce across all quorum endpoints and returns the maximum observed pending count
// to prevent load-balanced lagging RPC nodes from causing accidental same-nonce transaction replacement.
func (c *RPCClient) GetTransactionCount(ctx context.Context, addr string, blockTag string) (uint64, error) {
	if blockTag == "" {
		blockTag = "pending"
	}
	if len(c.readEndpoints) <= 1 {
		var hexCnt string
		if err := c.Call(ctx, "eth_getTransactionCount", []any{addr, blockTag}, &hexCnt); err != nil {
			return 0, err
		}
		return ParseHexUint64(hexCnt)
	}
	var (
		mu       sync.Mutex
		maxNonce uint64
		gotAny   bool
		firstErr error
		wg       sync.WaitGroup
	)
	for _, ep := range c.readEndpoints {
		wg.Add(1)
		go func(endpoint string) {
			defer wg.Done()
			raw, err := c.callEndpointRaw(ctx, endpoint, "eth_getTransactionCount", []any{addr, blockTag})
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			var hexCnt string
			if err := json.Unmarshal(raw, &hexCnt); err == nil {
				if n, perr := ParseHexUint64(hexCnt); perr == nil {
					mu.Lock()
					if !gotAny || n > maxNonce {
						maxNonce = n
						gotAny = true
					}
					mu.Unlock()
				}
			}
		}(ep)
	}
	wg.Wait()
	if !gotAny {
		return 0, firstErr
	}
	return maxNonce, nil
}

func (c *RPCClient) GasPrice(ctx context.Context) (*big.Int, error) {
	var hexGP string
	if err := c.Call(ctx, "eth_gasPrice", []any{}, &hexGP); err != nil {
		return nil, err
	}
	return ParseHexBig(hexGP)
}

func (c *RPCClient) MaxPriorityFeePerGas(ctx context.Context) (*big.Int, error) {
	var hexTip string
	if err := c.Call(ctx, "eth_maxPriorityFeePerGas", []any{}, &hexTip); err != nil {
		return nil, err
	}
	return ParseHexBig(hexTip)
}

func (c *RPCClient) EstimateGas(ctx context.Context, msg CallMsg, blockTag string) (uint64, error) {
	params := []any{msg}
	if blockTag != "" {
		params = append(params, blockTag)
	}
	var hexGas string
	if err := c.Call(ctx, "eth_estimateGas", params, &hexGas); err != nil {
		return 0, err
	}
	return ParseHexUint64(hexGas)
}

func (c *RPCClient) EthCall(ctx context.Context, msg CallMsg, blockTag string) ([]byte, error) {
	if blockTag == "" {
		blockTag = "pending"
	}
	var hexOut string
	if err := c.Call(ctx, "eth_call", []any{msg, blockTag}, &hexOut); err != nil {
		return nil, err
	}
	return ParseHexBytes(hexOut)
}

// DebugTraceCall runs debug_traceCall with callTracer + withLog:true on `"pending"` (falling back to `"latest"`
// only if the upstream node explicitly rejects the `"pending"` block tag).
func (c *RPCClient) DebugTraceCall(ctx context.Context, msg CallMsg) (*CallTraceFrame, string, error) {
	opts := map[string]any{
		"tracer": "callTracer",
		"tracerConfig": map[string]any{
			"withLog": true,
		},
	}
	var frame CallTraceFrame
	err := c.Call(ctx, "debug_traceCall", []any{msg, "pending", opts}, &frame)
	if err == nil {
		return &frame, "pending", nil
	}
	if strings.Contains(strings.ToLower(err.Error()), "pending") {
		var frameLatest CallTraceFrame
		if err2 := c.Call(ctx, "debug_traceCall", []any{msg, "latest", opts}, &frameLatest); err2 == nil {
			return &frameLatest, "latest", nil
		}
	}
	return nil, "", err
}

// SendRawTransaction submits the signed transaction to the dedicated private/MEV-protected broadcast endpoint.
func (c *RPCClient) SendRawTransaction(ctx context.Context, rawTx []byte) (string, error) {
	hexTx := "0x" + hex.EncodeToString(rawTx)
	raw, err := c.callEndpointRaw(ctx, c.broadcastEndpoint, "eth_sendRawTransaction", []any{hexTx})
	if err != nil {
		return "", err
	}
	var txHash string
	if err := json.Unmarshal(raw, &txHash); err != nil {
		return "", err
	}
	return txHash, nil
}

func (c *RPCClient) GetTransactionReceipt(ctx context.Context, txHash string) (*TxReceipt, error) {
	var rcpt *TxReceipt
	if err := c.Call(ctx, "eth_getTransactionReceipt", []any{txHash}, &rcpt); err != nil {
		return nil, err
	}
	return rcpt, nil
}
