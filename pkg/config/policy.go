package config

import (
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const NativeAssetKey = "native"

// AssetLimits defines exact raw big.Int ceilings (wei or smallest ERC-20 unit) for an asset.
type AssetLimits struct {
	Symbol           string `yaml:"symbol" json:"symbol"`
	Decimals         uint8  `yaml:"decimals" json:"decimals"`
	Contract         string `yaml:"contract,omitempty" json:"contract,omitempty"` // Empty or "native" for native coin
	IsWrappedNative  bool   `yaml:"is_wrapped_native,omitempty" json:"is_wrapped_native,omitempty"`
	EscalateAbove    string `yaml:"escalate_above" json:"escalate_above"`
	HardPerTxLimit   string `yaml:"hard_per_tx_limit" json:"hard_per_tx_limit"`
	AgentDailyLimit  string `yaml:"agent_daily_limit" json:"agent_daily_limit"`
	GlobalDailyLimit string `yaml:"global_daily_limit" json:"global_daily_limit"`
	MaxApproval      string `yaml:"max_approval,omitempty" json:"max_approval,omitempty"`
}

// ParsedAssetLimits holds validated *big.Int limits keyed by normalized asset key ("native" or lowercased 0x address).
type ParsedAssetLimits struct {
	Key              string
	Symbol           string
	Decimals         uint8
	IsWrappedNative  bool
	EscalateAbove    *big.Int
	HardPerTxLimit   *big.Int
	AgentDailyLimit  *big.Int
	GlobalDailyLimit *big.Int
	MaxApproval      *big.Int
}

// ContractRule constrains allowed 4-byte selectors for a whitelisted target contract.
type ContractRule struct {
	Address          string   `yaml:"address" json:"address"`
	Name             string   `yaml:"name,omitempty" json:"name,omitempty"`
	AllowedSelectors []string `yaml:"allowed_selectors,omitempty" json:"allowed_selectors,omitempty"`
	AllowAnySelector bool     `yaml:"allow_any_selector,omitempty" json:"allow_any_selector,omitempty"`
}

// AgentPolicy defines credentials and per-agent overrides.
type AgentPolicy struct {
	ID                          string `yaml:"id" json:"id"`
	Name                        string `yaml:"name,omitempty" json:"name,omitempty"`
	Token                       string `yaml:"token" json:"-"` // Supports "env:VAR_NAME"
	MaxTxPerMinute              int    `yaml:"max_tx_per_minute" json:"max_tx_per_minute"`
	MaxPendingApprovalsPerAgent int    `yaml:"max_pending_approvals" json:"max_pending_approvals"`
}

// GasPolicy prevents gas-griefing wallet drain attacks.
type GasPolicy struct {
	MaxGasLimit            uint64 `yaml:"max_gas_limit" json:"max_gas_limit"`
	MaxFeePerGasGwei       uint64 `yaml:"max_fee_per_gas_gwei" json:"max_fee_per_gas_gwei"`
	MaxPriorityFeePerGasGw uint64 `yaml:"max_priority_fee_per_gas_gwei" json:"max_priority_fee_per_gas_gwei"`
}

// EIP7702Policy configures EIP-7702 delegation protections.
type EIP7702Policy struct {
	BlockSetCodeTx   bool     `yaml:"block_set_code_tx" json:"block_set_code_tx"`
	AllowedDelegates []string `yaml:"allowed_delegates,omitempty" json:"allowed_delegates,omitempty"`
}

// EIP712Policy configures typed-data signing rules.
type EIP712Policy struct {
	AllowEIP3009         bool     `yaml:"allow_eip3009" json:"allow_eip3009"`
	MaxEIP3009TTLSeconds uint64   `yaml:"max_eip3009_ttl_sec" json:"max_eip3009_ttl_sec"`
	TrustedTokens        []string `yaml:"trusted_tokens,omitempty" json:"trusted_tokens,omitempty"`
	AllowSIWEOnly        bool     `yaml:"allow_siwe_only" json:"allow_siwe_only"`
	AllowedSIWEDomains   []string `yaml:"allowed_siwe_domains,omitempty" json:"allowed_siwe_domains,omitempty"`
}

// SimulationPolicy governs pre-sign EVM execution checks.
type SimulationPolicy struct {
	RequireTraceSimulation   bool     `yaml:"require_trace_simulation" json:"require_trace_simulation"`
	AllowedDelegateCallAddrs []string `yaml:"allowed_delegatecall_targets,omitempty" json:"allowed_delegatecall_targets,omitempty"`
}

// ServerConfig configures network listeners, multi-RPC quorum / private broadcast routing, and signer loading.
type ServerConfig struct {
	UpstreamRPCURL       string              `yaml:"upstream_rpc_url,omitempty" json:"upstream_rpc_url,omitempty"`
	UpstreamRPCURLs      []string            `yaml:"upstream_rpc_urls,omitempty" json:"upstream_rpc_urls,omitempty"`
	BroadcastRPCURL      string              `yaml:"broadcast_rpc_url,omitempty" json:"broadcast_rpc_url,omitempty"`
	ChainRPCs            map[uint64][]string `yaml:"chain_rpcs,omitempty" json:"chain_rpcs,omitempty"`
	ChainBroadcastRPCs   map[uint64]string   `yaml:"chain_broadcast_rpcs,omitempty" json:"chain_broadcast_rpcs,omitempty"`
	RPCListenAddr        string              `yaml:"rpc_listen_addr" json:"rpc_listen_addr"`
	AdminListenAddr      string              `yaml:"admin_listen_addr" json:"admin_listen_addr"`
	AdminToken           string              `yaml:"admin_token" json:"-"` // Supports "env:VAR_NAME"
	KeystorePath         string              `yaml:"keystore_path,omitempty" json:"keystore_path,omitempty"`
	PrivateKeyEnv        string              `yaml:"private_key_env,omitempty" json:"private_key_env,omitempty"`
	AuditHMACSecret      string              `yaml:"audit_hmac_secret,omitempty" json:"-"` // Optional explicit secret or "env:VAR"
	AllowedOrigins       []string            `yaml:"allowed_mcp_origins,omitempty" json:"allowed_mcp_origins,omitempty"`
	WebhookURL           string              `yaml:"webhook_url,omitempty" json:"webhook_url,omitempty"`
	AllowLoopbackWebhook bool                `yaml:"allow_loopback_webhook,omitempty" json:"allow_loopback_webhook,omitempty"`
	AllowRawTxRelay      bool                `yaml:"allow_raw_tx_relay" json:"allow_raw_tx_relay"`
	AllowClientNonce     bool                `yaml:"allow_client_nonce" json:"allow_client_nonce"`
	ApprovalTTLSec       uint64              `yaml:"approval_ttl_sec" json:"approval_ttl_sec"`
}

// Policy is the root fail-closed configuration document for agent-sign-firewall.
type Policy struct {
	Version           string           `yaml:"version" json:"version"`
	Server            ServerConfig     `yaml:"server" json:"server"`
	AllowedChainIDs   []uint64         `yaml:"allowed_chain_ids" json:"allowed_chain_ids"`
	StrictAllowlist   bool             `yaml:"strict_allowlist" json:"strict_allowlist"`
	AllowedRecipients []string         `yaml:"allowed_recipients" json:"allowed_recipients"`
	AllowedContracts  []ContractRule   `yaml:"allowed_contracts" json:"allowed_contracts"`
	BlacklistedAddrs  []string         `yaml:"blacklisted_addresses" json:"blacklisted_addresses"`
	Gas               GasPolicy        `yaml:"gas" json:"gas"`
	EIP7702           EIP7702Policy    `yaml:"eip7702" json:"eip7702"`
	EIP712            EIP712Policy     `yaml:"eip712" json:"eip712"`
	Simulation        SimulationPolicy `yaml:"simulation" json:"simulation"`
	Assets            []AssetLimits    `yaml:"assets" json:"assets"`
	Agents            []AgentPolicy    `yaml:"agents" json:"agents"`

	// Compiled lookup caches populated during Validate()
	parsedAssets    map[string]*ParsedAssetLimits
	recipientSet    map[string]bool
	blacklistSet    map[string]bool
	contractRules   map[string]ContractRule
	selectorMaps    map[string]map[string]bool
	chainSet        map[uint64]bool
	delegateSet     map[string]bool
	delegateCallSet map[string]bool
	trusted3009Set  map[string]bool
	agentsByID      map[string]AgentPolicy
	defaultReadRPCs []string
	chainReadRPCs   map[uint64][]string
	chainWriteRPCs  map[uint64]string
}

// LoadPolicy reads, resolves env: references, and strictly validates a YAML policy file.
func LoadPolicy(path string) (*Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %s: %w", path, err)
	}
	return ParsePolicy(raw)
}

// ParsePolicy parses and validates raw YAML bytes.
func ParsePolicy(raw []byte) (*Policy, error) {
	p := &Policy{
		StrictAllowlist: true,
		EIP7702:         EIP7702Policy{BlockSetCodeTx: true},
		Simulation:      SimulationPolicy{RequireTraceSimulation: true},
	}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("parse policy yaml: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

func resolveSecret(val string) (string, error) {
	val = strings.TrimSpace(val)
	if strings.HasPrefix(val, "env:") {
		envName := strings.TrimSpace(strings.TrimPrefix(val, "env:"))
		if envName == "" {
			return "", fmt.Errorf("empty env variable name in %q", val)
		}
		resolved := strings.TrimSpace(os.Getenv(envName))
		if resolved == "" {
			return "", fmt.Errorf("required environment variable %s is empty or unset", envName)
		}
		return resolved, nil
	}
	return val, nil
}

// IsValidHexAddress checks for an exact 20-byte 0x-prefixed hex address.
func IsValidHexAddress(addr string) bool {
	if len(addr) != 42 || (!strings.HasPrefix(addr, "0x") && !strings.HasPrefix(addr, "0X")) {
		return false
	}
	for _, c := range addr[2:] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func parseNonNegBigInt(field, s string) (*big.Int, error) {
	s = strings.ReplaceAll(strings.TrimSpace(s), "_", "")
	if s == "" {
		return nil, fmt.Errorf("%s cannot be empty", field)
	}
	bi := new(big.Int)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if _, ok := bi.SetString(s[2:], 16); !ok {
			return nil, fmt.Errorf("invalid hex integer in %s: %q", field, s)
		}
	} else {
		if _, ok := bi.SetString(s, 10); !ok {
			return nil, fmt.Errorf("invalid decimal integer in %s: %q", field, s)
		}
	}
	if bi.Sign() < 0 {
		return nil, fmt.Errorf("%s cannot be negative", field)
	}
	return bi, nil
}

// Validate enforces fail-closed invariants and builds O(1) lookup maps.
func (p *Policy) Validate() error {
	if len(p.AllowedChainIDs) == 0 {
		return fmt.Errorf("policy: allowed_chain_ids cannot be empty (fail-closed)")
	}
	p.chainSet = make(map[uint64]bool, len(p.AllowedChainIDs))
	for _, cid := range p.AllowedChainIDs {
		if cid == 0 {
			return fmt.Errorf("policy: chain_id 0 is forbidden (cross-chain replay risk)")
		}
		p.chainSet[cid] = true
	}

	// Resolve default & multi-RPC quorum read endpoints + private broadcast endpoints
	p.defaultReadRPCs = nil
	if strings.TrimSpace(p.Server.UpstreamRPCURL) != "" {
		upRPC, err := resolveSecret(p.Server.UpstreamRPCURL)
		if err != nil {
			return fmt.Errorf("policy: server.upstream_rpc_url: %w", err)
		}
		p.Server.UpstreamRPCURL = upRPC
		p.defaultReadRPCs = append(p.defaultReadRPCs, upRPC)
	}
	if len(p.Server.UpstreamRPCURLs) > 0 {
		resolvedList := make([]string, 0, len(p.Server.UpstreamRPCURLs))
		for i, rawU := range p.Server.UpstreamRPCURLs {
			u, err := resolveSecret(rawU)
			if err != nil {
				return fmt.Errorf("policy: server.upstream_rpc_urls[%d]: %w", i, err)
			}
			if u != "" {
				resolvedList = append(resolvedList, u)
			}
		}
		p.Server.UpstreamRPCURLs = resolvedList
		for _, u := range resolvedList {
			if !containsString(p.defaultReadRPCs, u) {
				p.defaultReadRPCs = append(p.defaultReadRPCs, u)
			}
		}
	}
	if strings.TrimSpace(p.Server.BroadcastRPCURL) != "" {
		bRPC, err := resolveSecret(p.Server.BroadcastRPCURL)
		if err != nil {
			return fmt.Errorf("policy: server.broadcast_rpc_url: %w", err)
		}
		p.Server.BroadcastRPCURL = bRPC
	}

	p.chainReadRPCs = make(map[uint64][]string)
	for cid, urls := range p.Server.ChainRPCs {
		if !p.chainSet[cid] {
			return fmt.Errorf("policy: server.chain_rpcs configured for disallowed chainId %d", cid)
		}
		var list []string
		for i, rawU := range urls {
			u, err := resolveSecret(rawU)
			if err != nil {
				return fmt.Errorf("policy: server.chain_rpcs[%d][%d]: %w", cid, i, err)
			}
			if u != "" && !containsString(list, u) {
				list = append(list, u)
			}
		}
		if len(list) > 0 {
			p.chainReadRPCs[cid] = list
		}
	}
	p.chainWriteRPCs = make(map[uint64]string)
	for cid, rawU := range p.Server.ChainBroadcastRPCs {
		if !p.chainSet[cid] {
			return fmt.Errorf("policy: server.chain_broadcast_rpcs configured for disallowed chainId %d", cid)
		}
		u, err := resolveSecret(rawU)
		if err != nil {
			return fmt.Errorf("policy: server.chain_broadcast_rpcs[%d]: %w", cid, err)
		}
		p.chainWriteRPCs[cid] = u
	}

	if len(p.defaultReadRPCs) == 0 && len(p.chainReadRPCs) == 0 {
		return fmt.Errorf("policy: at least server.upstream_rpc_url, server.upstream_rpc_urls, or server.chain_rpcs is required")
	}
	if p.Server.UpstreamRPCURL == "" && len(p.defaultReadRPCs) > 0 {
		p.Server.UpstreamRPCURL = p.defaultReadRPCs[0]
	}

	if p.Server.RPCListenAddr == "" {
		p.Server.RPCListenAddr = "127.0.0.1:18545"
	}
	if p.Server.AdminListenAddr == "" {
		p.Server.AdminListenAddr = "127.0.0.1:18546"
	}
	if p.Server.ApprovalTTLSec == 0 {
		p.Server.ApprovalTTLSec = 600
	}

	adminTok, err := resolveSecret(p.Server.AdminToken)
	if err != nil {
		return fmt.Errorf("policy: server.admin_token: %w", err)
	}
	if len(adminTok) < 12 {
		return fmt.Errorf("policy: server.admin_token must be at least 12 characters")
	}
	p.Server.AdminToken = adminTok

	if p.Server.AuditHMACSecret != "" {
		sec, err := resolveSecret(p.Server.AuditHMACSecret)
		if err != nil {
			return fmt.Errorf("policy: server.audit_hmac_secret: %w", err)
		}
		p.Server.AuditHMACSecret = sec
	}

	if p.Server.WebhookURL != "" {
		whURL, err := resolveSecret(p.Server.WebhookURL)
		if err != nil {
			return fmt.Errorf("policy: server.webhook_url: %w", err)
		}
		p.Server.WebhookURL = whURL
		if err := ValidateSafeWebhookURL(p.Server.WebhookURL, p.Server.AllowLoopbackWebhook); err != nil {
			return fmt.Errorf("policy: server.webhook_url unsafe: %w", err)
		}
	}

	// Gas defaults & bounds
	if p.Gas.MaxGasLimit == 0 {
		p.Gas.MaxGasLimit = 1_500_000
	}
	if p.Gas.MaxFeePerGasGwei == 0 {
		p.Gas.MaxFeePerGasGwei = 200
	}
	if p.Gas.MaxPriorityFeePerGasGw == 0 {
		p.Gas.MaxPriorityFeePerGasGw = 50
	}

	if p.EIP712.MaxEIP3009TTLSeconds == 0 {
		p.EIP712.MaxEIP3009TTLSeconds = 3600
	}

	// Address sets
	p.recipientSet = make(map[string]bool, len(p.AllowedRecipients))
	for _, r := range p.AllowedRecipients {
		if !IsValidHexAddress(r) {
			return fmt.Errorf("policy: invalid allowed_recipient address %q", r)
		}
		p.recipientSet[strings.ToLower(r)] = true
	}

	p.blacklistSet = make(map[string]bool, len(p.BlacklistedAddrs))
	for _, b := range p.BlacklistedAddrs {
		if !IsValidHexAddress(b) {
			return fmt.Errorf("policy: invalid blacklisted_address %q", b)
		}
		p.blacklistSet[strings.ToLower(b)] = true
	}

	p.contractRules = make(map[string]ContractRule, len(p.AllowedContracts))
	p.selectorMaps = make(map[string]map[string]bool, len(p.AllowedContracts))
	for _, cr := range p.AllowedContracts {
		if !IsValidHexAddress(cr.Address) {
			return fmt.Errorf("policy: invalid allowed_contracts address %q", cr.Address)
		}
		addr := strings.ToLower(cr.Address)
		if p.blacklistSet[addr] {
			return fmt.Errorf("policy: address %s cannot be both whitelisted and blacklisted", addr)
		}
		sels := make(map[string]bool, len(cr.AllowedSelectors))
		for _, sel := range cr.AllowedSelectors {
			sel = strings.ToLower(strings.TrimSpace(sel))
			if len(sel) != 10 || !strings.HasPrefix(sel, "0x") {
				return fmt.Errorf("policy: invalid 4-byte selector %q for contract %s", sel, cr.Address)
			}
			sels[sel] = true
		}
		if !cr.AllowAnySelector && len(sels) == 0 {
			return fmt.Errorf("policy: contract %s must specify allowed_selectors or allow_any_selector=true", cr.Address)
		}
		p.contractRules[addr] = cr
		p.selectorMaps[addr] = sels
	}

	p.delegateSet = make(map[string]bool, len(p.EIP7702.AllowedDelegates))
	for _, d := range p.EIP7702.AllowedDelegates {
		if !IsValidHexAddress(d) {
			return fmt.Errorf("policy: invalid eip7702.allowed_delegates address %q", d)
		}
		p.delegateSet[strings.ToLower(d)] = true
	}

	p.delegateCallSet = make(map[string]bool, len(p.Simulation.AllowedDelegateCallAddrs))
	for _, d := range p.Simulation.AllowedDelegateCallAddrs {
		if !IsValidHexAddress(d) {
			return fmt.Errorf("policy: invalid allowed_delegatecall_targets address %q", d)
		}
		p.delegateCallSet[strings.ToLower(d)] = true
	}

	p.trusted3009Set = make(map[string]bool, len(p.EIP712.TrustedTokens))
	for _, t := range p.EIP712.TrustedTokens {
		if !IsValidHexAddress(t) {
			return fmt.Errorf("policy: invalid eip712.trusted_tokens address %q", t)
		}
		p.trusted3009Set[strings.ToLower(t)] = true
	}

	// Validate per-asset limits (must include "native")
	p.parsedAssets = make(map[string]*ParsedAssetLimits, len(p.Assets))
	for _, a := range p.Assets {
		key := strings.ToLower(strings.TrimSpace(a.Contract))
		if key == "" || key == NativeAssetKey {
			key = NativeAssetKey
		} else if !IsValidHexAddress(key) {
			return fmt.Errorf("policy: invalid asset contract address %q", a.Contract)
		}
		if _, dup := p.parsedAssets[key]; dup {
			return fmt.Errorf("policy: duplicate asset configuration for %s", key)
		}

		esc, err := parseNonNegBigInt("escalate_above", a.EscalateAbove)
		if err != nil {
			return fmt.Errorf("policy asset %s: %w", key, err)
		}
		hardTx, err := parseNonNegBigInt("hard_per_tx_limit", a.HardPerTxLimit)
		if err != nil {
			return fmt.Errorf("policy asset %s: %w", key, err)
		}
		agentDay, err := parseNonNegBigInt("agent_daily_limit", a.AgentDailyLimit)
		if err != nil {
			return fmt.Errorf("policy asset %s: %w", key, err)
		}
		globDay, err := parseNonNegBigInt("global_daily_limit", a.GlobalDailyLimit)
		if err != nil {
			return fmt.Errorf("policy asset %s: %w", key, err)
		}
		if esc.Cmp(hardTx) > 0 {
			return fmt.Errorf("policy asset %s: escalate_above (%s) > hard_per_tx_limit (%s)", key, esc, hardTx)
		}
		if hardTx.Cmp(agentDay) > 0 {
			return fmt.Errorf("policy asset %s: hard_per_tx_limit (%s) > agent_daily_limit (%s)", key, hardTx, agentDay)
		}
		if agentDay.Cmp(globDay) > 0 {
			return fmt.Errorf("policy asset %s: agent_daily_limit (%s) > global_daily_limit (%s)", key, agentDay, globDay)
		}

		maxApp := new(big.Int).Set(hardTx)
		if strings.TrimSpace(a.MaxApproval) != "" {
			maxApp, err = parseNonNegBigInt("max_approval", a.MaxApproval)
			if err != nil {
				return fmt.Errorf("policy asset %s: %w", key, err)
			}
		}

		sym := strings.TrimSpace(a.Symbol)
		if sym == "" {
			if key == NativeAssetKey {
				sym = "ETH"
			} else {
				sym = "ERC20"
			}
		}
		p.parsedAssets[key] = &ParsedAssetLimits{
			Key:              key,
			Symbol:           sym,
			Decimals:         a.Decimals,
			IsWrappedNative:  a.IsWrappedNative,
			EscalateAbove:    esc,
			HardPerTxLimit:   hardTx,
			AgentDailyLimit:  agentDay,
			GlobalDailyLimit: globDay,
			MaxApproval:      maxApp,
		}
	}
	if _, ok := p.parsedAssets[NativeAssetKey]; !ok {
		return fmt.Errorf("policy: assets list must include a 'native' entry")
	}

	// Validate agents
	if len(p.Agents) == 0 {
		return fmt.Errorf("policy: at least one agent must be configured")
	}
	p.agentsByID = make(map[string]AgentPolicy, len(p.Agents))
	for i := range p.Agents {
		ag := &p.Agents[i]
		ag.ID = strings.TrimSpace(ag.ID)
		if ag.ID == "" {
			return fmt.Errorf("policy: agent[%d] id cannot be empty", i)
		}
		tok, err := resolveSecret(ag.Token)
		if err != nil {
			return fmt.Errorf("policy agent %s token: %w", ag.ID, err)
		}
		if len(tok) < 12 {
			return fmt.Errorf("policy agent %s: token must be at least 12 characters", ag.ID)
		}
		ag.Token = tok
		if ag.MaxTxPerMinute <= 0 {
			ag.MaxTxPerMinute = 30
		}
		if ag.MaxPendingApprovalsPerAgent <= 0 {
			ag.MaxPendingApprovalsPerAgent = 5
		}
		if _, dup := p.agentsByID[ag.ID]; dup {
			return fmt.Errorf("policy: duplicate agent id %q", ag.ID)
		}
		p.agentsByID[ag.ID] = *ag
	}

	return nil
}

// IsBlockedWebhookIP blocks cloud metadata, unspecified, multicast, and (unless allowLoopback=true) loopback/private ranges.
func IsBlockedWebhookIP(ip net.IP, allowLoopback bool) bool {
	if ip == nil {
		return true
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ip.String() == "169.254.169.254" {
		return true
	}
	if ip.IsLoopback() {
		return !allowLoopback
	}
	if ip.IsPrivate() {
		return !allowLoopback
	}
	return false
}

// ValidateSafeWebhookURL validates static URL structure against SSRF (live DNS resolution is also checked at dial time).
func ValidateSafeWebhookURL(rawURL string, allowLoopback bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("missing hostname")
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "metadata.google.internal" || strings.Contains(lowerHost, "169.254.169.254") {
		return fmt.Errorf("cloud metadata host %q is blocked (SSRF protection)", host)
	}
	if !allowLoopback && (lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost")) {
		return fmt.Errorf("loopback webhook host %q blocked unless allow_loopback_webhook=true", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsBlockedWebhookIP(ip, allowLoopback) {
			return fmt.Errorf("target IP %s is blocked by SSRF policy", host)
		}
	}
	return nil
}

// RedactEndpointURL strips credentials, API-key path segments, and query parameters before printing in `asf policy inspect`.
func RedactEndpointURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "<redacted-url>"
	}
	out := u.Scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		out += "/***"
	}
	return out
}

// SanitizedCopy returns a copy of Policy with all RPC API keys, webhook paths, and secrets redacted for safe display.
func (p *Policy) SanitizedCopy() Policy {
	cp := *p
	cp.Server.UpstreamRPCURL = RedactEndpointURL(cp.Server.UpstreamRPCURL)
	if len(cp.Server.UpstreamRPCURLs) > 0 {
		red := make([]string, len(cp.Server.UpstreamRPCURLs))
		for i, u := range cp.Server.UpstreamRPCURLs {
			red[i] = RedactEndpointURL(u)
		}
		cp.Server.UpstreamRPCURLs = red
	}
	cp.Server.BroadcastRPCURL = RedactEndpointURL(cp.Server.BroadcastRPCURL)
	cp.Server.WebhookURL = RedactEndpointURL(cp.Server.WebhookURL)
	if len(cp.Server.ChainRPCs) > 0 {
		m := make(map[uint64][]string, len(cp.Server.ChainRPCs))
		for cid, list := range cp.Server.ChainRPCs {
			r := make([]string, len(list))
			for i, u := range list {
				r[i] = RedactEndpointURL(u)
			}
			m[cid] = r
		}
		cp.Server.ChainRPCs = m
	}
	if len(cp.Server.ChainBroadcastRPCs) > 0 {
		m := make(map[uint64]string, len(cp.Server.ChainBroadcastRPCs))
		for cid, u := range cp.Server.ChainBroadcastRPCs {
			m[cid] = RedactEndpointURL(u)
		}
		cp.Server.ChainBroadcastRPCs = m
	}
	return cp
}

func containsString(slice []string, s string) bool {
	for _, x := range slice {
		if x == s {
			return true
		}
	}
	return false
}

// HasChainRPCOverride reports whether policy explicitly configures per-chain
// read or broadcast RPC overrides for chainID (distinct from the default RPC).
func (p *Policy) HasChainRPCOverride(chainID uint64) bool {
	if chainID == 0 {
		return false
	}
	return len(p.chainReadRPCs[chainID]) > 0 || p.chainWriteRPCs[chainID] != ""
}

// ReadRPCURLs returns the ordered read/quorum RPC endpoints for chainID (0 = default endpoints).
func (p *Policy) ReadRPCURLs(chainID uint64) []string {
	if chainID != 0 {
		if list := p.chainReadRPCs[chainID]; len(list) > 0 {
			return list
		}
	}
	return p.defaultReadRPCs
}

// BroadcastRPCURLForChain returns the dedicated private/MEV-protected broadcast endpoint for chainID
// (falling back to the primary read RPC if no separate broadcast endpoint is configured).
func (p *Policy) BroadcastRPCURLForChain(chainID uint64) string {
	if chainID != 0 {
		if u := p.chainWriteRPCs[chainID]; u != "" {
			return u
		}
	}
	if p.Server.BroadcastRPCURL != "" {
		return p.Server.BroadcastRPCURL
	}
	if list := p.ReadRPCURLs(chainID); len(list) > 0 {
		return list[0]
	}
	return p.Server.UpstreamRPCURL
}

// Lookup helpers (read-only after Validate)

func (p *Policy) IsChainAllowed(chainID uint64) bool       { return p.chainSet[chainID] }
func (p *Policy) IsBlacklisted(addr string) bool           { return p.blacklistSet[strings.ToLower(addr)] }
func (p *Policy) IsRecipientAllowed(addr string) bool      { return p.recipientSet[strings.ToLower(addr)] }
func (p *Policy) Is7702DelegateAllowed(addr string) bool   { return p.delegateSet[strings.ToLower(addr)] }
func (p *Policy) IsDelegateCallAllowed(addr string) bool   { return p.delegateCallSet[strings.ToLower(addr)] }
func (p *Policy) IsTrustedEIP3009Token(addr string) bool   { return p.trusted3009Set[strings.ToLower(addr)] }
func (p *Policy) Asset(key string) *ParsedAssetLimits      { return p.parsedAssets[strings.ToLower(key)] }
func (p *Policy) AllAssets() map[string]*ParsedAssetLimits { return p.parsedAssets }
func (p *Policy) AgentByID(id string) (AgentPolicy, bool)  { a, ok := p.agentsByID[id]; return a, ok }

func (p *Policy) IsContractCallAllowed(addr, selector4B string) (ContractRule, bool) {
	key := strings.ToLower(addr)
	cr, ok := p.contractRules[key]
	if !ok {
		return ContractRule{}, false
	}
	if cr.AllowAnySelector {
		return cr, true
	}
	sels := p.selectorMaps[key]
	return cr, sels[strings.ToLower(selector4B)]
}

func (p *Policy) HasContract(addr string) bool {
	_, ok := p.contractRules[strings.ToLower(addr)]
	return ok
}
